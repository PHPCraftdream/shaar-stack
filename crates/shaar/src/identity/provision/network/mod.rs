//! Network section of generated configuration files.
//!
//! `Public` files carry the bootstrap hosts and Yggdrasil peers of the
//! recorded public smoke contract (owner decision 2026-11-17); `Private`
//! files stay direct-only. Nothing here contacts a network.

/// Network shape of a generated configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkChoice {
    /// Direct-only file without a `network` object (the legacy first run).
    #[default]
    Private,
    /// Composed file with public Mainline bootstrap hosts and Yggdrasil peers.
    Public,
    /// [`NetworkChoice::Public`] plus the two public pkarr mirrors, written
    /// only after the explicit consent of one operator at an interactive
    /// init: the two hosts are one operator, so both are written or neither.
    PublicWithMirrors,
}

impl NetworkChoice {
    /// The blocking core of [`NetworkChoice::interactive_public_async`]:
    /// asks on the terminal, and only an explicit `y`/`yes` upgrades
    /// [`NetworkChoice::Public`] to [`NetworkChoice::PublicWithMirrors`].
    /// A non-terminal stdin or stderr is a no, never a consent.
    fn interactive_public() -> Self {
        use std::io::IsTerminal;
        let mut stdin = std::io::stdin().lock();
        let mut stderr = std::io::stderr().lock();
        if !stdin.is_terminal() || !stderr.is_terminal() {
            return Self::Public;
        }
        if prompt(&mut stdin, &mut stderr) {
            Self::PublicWithMirrors
        } else {
            Self::Public
        }
    }

    /// The public choice of an interactive `init`: asks on the terminal, and
    /// only an explicit `y`/`yes` upgrades [`NetworkChoice::Public`] to
    /// [`NetworkChoice::PublicWithMirrors`]. A non-terminal stdin or stderr
    /// is a no, never a consent; the prompt runs on the blocking pool, and a
    /// failed join stays a plain public choice, never a consent.
    pub async fn interactive_public_async() -> Self {
        tokio::task::spawn_blocking(Self::interactive_public)
            .await
            .unwrap_or(Self::Public)
    }
}

/// The consent question shown by the terminal prompt of
/// [`NetworkChoice::interactive_public_async`].
const QUESTION: &str = "Use public pkarr mirrors pkarr.pubky.app and pkarr.pubky.org? \
Both are run by one operator, not independent. A mirror is somebody else's server \
and sees the record. [y/N] ";

/// Whether one answer line consents: only an explicit `y` or `yes` does, in
/// any casing; everything else (empty, EOF, garbage, `n`, `no`) means no.
/// Nothing is ever consented by default.
fn mirrors_answer(line: &str) -> bool {
    let answer = line.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

/// The offline prompt core of the interactive question: one bounded answer
/// line from `input`, the question on `output`. A truncated line (no newline
/// inside the bound) is not an answer and never consents.
fn prompt(input: &mut dyn std::io::BufRead, output: &mut dyn std::io::Write) -> bool {
    use std::io::{BufRead, Read};
    const MAX_ANSWER: u64 = 256;
    if output.write_all(QUESTION.as_bytes()).is_err() || output.flush().is_err() {
        return false;
    }
    let mut line = String::new();
    match input.take(MAX_ANSWER).read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) if !line.ends_with('\n') => false,
        Ok(_) => mirrors_answer(&line),
    }
}

/// The full `network` object of a generated public file. `$pkarr_block` is
/// empty for the plain public file and the relay list for the mirrors file.
/// No comment goes inside the object: `config network` refuses to replace or
/// remove an object that holds one.
macro_rules! public_network {
    ($pkarr_block:expr) => {
        concat!(
            "## Public networks, written by init (use --private for a direct-only file).\n",
            "## The Server publishes a signed record in the Mainline DHT and the Client finds\n",
            "## it by the Server key alone; Yggdrasil carries the fallback when UDP is blocked.\n",
            "## Bootstrap hosts are resolved at startup. The Yggdrasil peers come from the\n",
            "## public list github.com/yggdrasil-network/public-peers; replace them freely.\n",
            "network: {\n",
            "    mainline: {\n",
            "        bootstrap: [\n",
            "            dht.libtorrent.org:25401\n",
            "            router.bittorrent.com:6881\n",
            "        ]\n",
            $pkarr_block,
            "    }\n",
            "    signaling: {\n",
            "        bind: 0.0.0.0:0\n",
            "    }\n",
            "    ygg: {\n",
            "        peers: [\n",
            "            tcp://ygg-pa.incognet.io:8883\n",
            "            tcp://mo.us.ygg.triplebit.org:9000\n",
            "        ]\n",
            "    }\n",
            "}\n",
        )
    };
}

/// The `network` object written for [`NetworkChoice::Public`], with its comments.
pub fn public_network_text() -> &'static str {
    public_network!("")
}

/// The `network` object for [`NetworkChoice::PublicWithMirrors`]: the public
/// template with the consent comment and the two pkarr mirror relays.
pub(super) fn public_network_mirrors_text() -> &'static str {
    public_network!(concat!(
        "        pkarr_relays: [\n",
        "            https://pkarr.pubky.app\n",
        "            https://pkarr.pubky.org\n",
        "        ]\n",
    ))
}

/// Appends the network section for `choice` to a generated file text.
pub(super) fn append(text: &mut String, choice: NetworkChoice) {
    match choice {
        NetworkChoice::Public => text.push_str(public_network_text()),
        NetworkChoice::PublicWithMirrors => text.push_str(public_network_mirrors_text()),
        NetworkChoice::Private => {}
    }
}

#[cfg(test)]
mod tests;
