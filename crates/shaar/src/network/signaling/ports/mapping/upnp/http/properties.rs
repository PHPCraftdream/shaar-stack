const PROPERTY_SEED: u64 = 0x514_4854_5450_0001;

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bounded(&mut self, upper: usize) -> usize {
        (self.next() as usize) % upper
    }
}

fn sized_response(total: usize, framing: Framing) -> Vec<u8> {
    let fixed_head = match framing {
        Framing::ContentLength => "",
        Framing::UntilEof => "HTTP/1.1 200 OK\r\n\r\n",
        Framing::Chunked => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
    };
    match framing {
        Framing::ContentLength => {
            let mut body_len = total;
            loop {
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n");
                let next = total - head.len();
                if next == body_len {
                    return [head.as_bytes(), &vec![b'a'; body_len]].concat();
                }
                body_len = next;
            }
        }
        Framing::UntilEof => {
            let body_len = total - fixed_head.len();
            [fixed_head.as_bytes(), &vec![b'a'; body_len]].concat()
        }
        Framing::Chunked => {
            let mut body_len = total - fixed_head.len() - 7;
            loop {
                let size_line = format!("{body_len:X}\r\n");
                let next = total - fixed_head.len() - size_line.len() - 7;
                if next == body_len {
                    return [
                        fixed_head.as_bytes(),
                        size_line.as_bytes(),
                        &vec![b'a'; body_len],
                        b"\r\n0\r\n\r\n",
                    ]
                    .concat();
                }
                body_len = next;
            }
        }
    }
}

fn random_cuts(length: usize, generator: &mut Generator) -> Vec<usize> {
    let count = 1 + generator.bounded(12);
    let mut cuts: Vec<usize> = (0..count)
        .map(|_| 1 + generator.bounded(length.saturating_sub(1).max(1)))
        .filter(|cut| *cut < length)
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

async fn read_result(bytes: Vec<u8>, cuts: Vec<usize>) -> Result<(u16, String), MapError> {
    let mut stream = FakeStream::new(bytes, cuts, usize::MAX);
    read_response(&mut stream)
        .await
        .map(|response| (response.status, response.body))
}

/// The expected outcome every split of `bytes` must produce, asserted against
/// the uncut read beforehand by the caller.
async fn assert_same_splits(bytes: &[u8], expected: Result<(u16, String), MapError>, seed: u64) {
    let mut generator = Generator(seed);
    for split in 1..bytes.len() {
        let actual = read_result(bytes.to_vec(), vec![split]).await;
        assert_eq!(actual, expected, "seed {seed:#018x} split {split}");
    }
    for case in 0..32 {
        let cuts = random_cuts(bytes.len(), &mut generator);
        let actual = read_result(bytes.to_vec(), cuts.clone()).await;
        assert_eq!(
            actual, expected,
            "seed {seed:#018x} case {case} cuts {cuts:?}"
        );
    }
}

/// For responses large enough that an exhaustive every-single-split sweep
/// would dominate debug test runtime, cover the exact-boundary cuts plus
/// seeded random multi-splits instead of all `bytes.len() - 1` splits. Every
/// cut must equal the caller's explicit `expected` outcome.
async fn assert_boundary_and_random_splits(
    bytes: &[u8],
    expected: Result<(u16, String), MapError>,
    boundary: usize,
    seed: u64,
) {
    let mut cuts: Vec<usize> = vec![1, bytes.len() / 3, bytes.len() / 2, bytes.len() - 1];
    for offset in -3i64..=4 {
        cuts.push((boundary as i64 + offset).max(1) as usize);
    }
    cuts.retain(|cut| *cut > 0 && *cut < bytes.len());
    cuts.sort_unstable();
    cuts.dedup();
    for (case, cut) in cuts.iter().enumerate() {
        let actual = read_result(bytes.to_vec(), vec![*cut]).await;
        assert_eq!(actual, expected, "seed {seed:#018x} case {case} cut {cut}");
    }
    let mut generator = Generator(seed);
    for case in 0..32 {
        let cuts = random_cuts(bytes.len(), &mut generator);
        let actual = read_result(bytes.to_vec(), cuts.clone()).await;
        assert_eq!(
            actual, expected,
            "seed {seed:#018x} case {case} cuts {cuts:?}"
        );
    }
}

/// The body an intact `response` must yield: derived from its own framing
/// rather than from running the reader, so it is an independent oracle.
fn expected_body(response: &[u8]) -> String {
    let head_len = find(response, HEAD_END).expect("complete head") + HEAD_END.len();
    let head = std::str::from_utf8(&response[..head_len])
        .expect("ascii head")
        .to_ascii_lowercase();
    let body_len = if head.contains("transfer-encoding: chunked") {
        let line_end = find(&response[head_len..], b"\r\n").expect("chunk size line");
        usize::from_str_radix(
            std::str::from_utf8(&response[head_len..head_len + line_end]).expect("ascii size"),
            16,
        )
        .expect("chunk size")
    } else if let Some(at) = head.find("content-length:") {
        head[at + "content-length:".len()..]
            .trim()
            .parse::<usize>()
            .expect("content length")
    } else {
        response.len() - head_len
    };
    "a".repeat(body_len)
}

fn chunked_answer() -> Vec<u8> {
    [
        b"HTTP/1.1 207 Multi-Status\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nWi\r\n".as_slice(),
        b"2\r\nki\r\n5\r\npedia\r\n0\r\n\r\n".as_slice(),
    ]
    .concat()
}

#[tokio::test]
async fn content_length_eof_and_chunked_responses_are_split_invariant() {
    let responses = [
        (
            b"HTTP/1.1 202 Accepted\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
            Ok((202_u16, "hello".to_owned())),
        ),
        (
            b"HTTP/1.0 503 Oops\r\n\r\n<fault/>".to_vec(),
            Ok((503_u16, "<fault/>".to_owned())),
        ),
        (chunked_answer(), Ok((207_u16, "Wikipedia".to_owned()))),
    ];
    for (case, (response, expected)) in responses.into_iter().enumerate() {
        let expected: Result<(u16, String), MapError> = expected;
        assert_same_splits(&response, expected, PROPERTY_SEED ^ case as u64).await;
    }
}

#[tokio::test]
async fn head_limit_and_response_limit_are_split_invariant() {
    let prefix = "HTTP/1.1 200 OK\r\nX-Pad: ";
    for (case, head_length) in [MAX_HEAD, MAX_HEAD + 1].into_iter().enumerate() {
        let padding = "a".repeat(head_length - prefix.len());
        let response = [prefix, padding.as_str(), "\r\n\r\n"].concat();
        let seed = PROPERTY_SEED ^ case as u64;
        let expected: Result<(u16, String), MapError> = if head_length == MAX_HEAD {
            Ok((200, String::new()))
        } else {
            Err(MapError::Unsupported)
        };
        assert_eq!(
            read_result(response.as_bytes().to_vec(), Vec::new()).await,
            expected,
            "seed {seed:#018x}: head cap boundary"
        );
        assert_boundary_and_random_splits(response.as_bytes(), expected, head_length, seed).await;
    }

    for (framing_case, framing) in [Framing::ContentLength, Framing::UntilEof, Framing::Chunked]
        .into_iter()
        .enumerate()
    {
        for (size_case, total) in [MAX_RESPONSE, MAX_RESPONSE + 1].into_iter().enumerate() {
            let response = sized_response(total, framing);
            let seed = PROPERTY_SEED ^ (framing_case * 2 + size_case) as u64;
            assert_eq!(
                response.len(),
                total,
                "seed {seed:#018x} case {framing_case}.{size_case}"
            );
            let expected: Result<(u16, String), MapError> = if total == MAX_RESPONSE {
                Ok((200, expected_body(&response)))
            } else {
                Err(MapError::Unsupported)
            };
            assert_eq!(
                read_result(response.clone(), Vec::new()).await,
                expected,
                "seed {seed:#018x} case {framing_case}.{size_case}: uncut baseline"
            );
            let mut cuts = vec![
                1,
                response.len() / 3,
                response.len() / 2,
                response.len() - 1,
                MAX_RESPONSE - 4095,
                MAX_RESPONSE - 1,
                MAX_RESPONSE,
            ];
            if total > MAX_RESPONSE {
                cuts.push(MAX_RESPONSE + 1);
            }
            cuts.retain(|cut| *cut > 0 && *cut < response.len());
            cuts.sort_unstable();
            cuts.dedup();
            let mut generator = Generator(seed);
            for case in 0..8 {
                let actual = read_result(response.clone(), cuts.clone()).await;
                let diagnostic = format!(
                    "seed {seed:#018x} case {framing_case}.{size_case}.{case} cuts {cuts:?}"
                );
                assert_eq!(actual, expected, "{diagnostic}");
                cuts = random_cuts(response.len(), &mut generator);
            }
        }
    }
}
