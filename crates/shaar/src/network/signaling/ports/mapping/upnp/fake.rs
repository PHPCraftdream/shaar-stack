//! A gateway on the loopback that speaks UPnP for the tests: an SSDP responder, a description
//! server and a SOAP endpoint, with a log of what it was asked.

use crate::network::signaling::ports::recv_past_reset;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Notify,
    task::JoinHandle,
};

pub(super) const EXTERNAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const IP_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

type Soap = Box<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;

/// What the fake does.
pub(crate) struct Script {
    pub description: String,
    pub path: String,
    pub location_host: Option<String>,
    /// Simulated source address for SSDP replies; no alias address is bound.
    pub response_source: Option<Ipv4Addr>,
    /// Destination an SSDP search must have targeted to receive an answer.
    pub answer_destination: Option<SocketAddr>,
    /// Answer only searches sent to this fake's unicast endpoint.
    pub answer_unicast_only: bool,
    pub ssdp_answers: bool,
    /// Junk SSDP datagrams sent before each valid answer.
    pub junk_answers: usize,
    /// Send a datagram larger than the 1,500-byte search buffer before each valid answer.
    pub oversized_junk: bool,
    pub st: String,
    /// Whether the description and the actions are answered; otherwise the connection is held.
    pub http_answers: bool,
    pub chunked: bool,
    /// The answer to a SOAP action, from its name and its body: the HTTP status and the text.
    pub soap: Soap,
    /// The pause before an `AddPortMapping` answer; `Duration::ZERO` answers at once. Other
    /// actions are never delayed.
    pub soap_delay: Duration,
    /// An action that is logged and never answered.
    pub held_action: Option<&'static str>,
}

impl Script {
    /// A gateway with one `WANIPConnection:1` service at `/ctl/IPConn` that grants everything.
    pub(crate) fn standard() -> Self {
        Self {
            description: description(&[(IP_SERVICE, "/ctl/IPConn")]),
            path: "/rootDesc.xml".to_owned(),
            location_host: None,
            response_source: None,
            answer_destination: None,
            answer_unicast_only: false,
            ssdp_answers: true,
            junk_answers: 0,
            oversized_junk: false,
            st: "urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            http_answers: true,
            chunked: false,
            soap: Box::new(|action, _| match action {
                "GetStatusInfo" => (
                    200,
                    answer(
                        action,
                        "<NewConnectionStatus>Connected</NewConnectionStatus>",
                    ),
                ),
                "GetExternalIPAddress" => (200, external_answer()),
                "GetSpecificPortMappingEntry" => (
                    200,
                    answer(
                        action,
                        "<NewInternalClient>127.0.0.1</NewInternalClient>\
                         <NewInternalPort>48896</NewInternalPort>",
                    ),
                ),
                "AddPortMapping" | "DeletePortMapping" => (200, answer(action, "")),
                _ => fault(401),
            }),
            soap_delay: Duration::ZERO,
            held_action: None,
        }
    }
}

/// A device description with the given services, `(type, controlURL)`, in one connection device.
pub(crate) fn description(services: &[(&str, &str)]) -> String {
    let list: String = services
        .iter()
        .map(|(kind, control)| {
            format!(
                "<service><serviceType>{kind}</serviceType>\
                 <controlURL>{control}</controlURL></service>"
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
         <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>\
         <deviceList><device>\
         <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device>\
         <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>\
         <serviceList>{list}</serviceList></device></deviceList></device>\
         </deviceList></device></root>"
    )
}

pub(crate) fn answer(action: &str, inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
         <s:Body><u:{action}Response xmlns:u=\"{IP_SERVICE}\">{inner}</u:{action}Response>\
         </s:Body></s:Envelope>"
    )
}

pub(crate) fn external_answer() -> String {
    answer(
        "GetExternalIPAddress",
        &format!("<NewExternalIPAddress>{EXTERNAL}</NewExternalIPAddress>"),
    )
}

/// A SOAP fault with a UPnP error code, as an HTTP 500.
pub(crate) fn fault(code: u16) -> (u16, String) {
    (
        500,
        format!(
            "<?xml version=\"1.0\"?><s:Envelope\
             xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
             <s:Body><s:Fault><faultcode>s:Client</faultcode><detail>\
             <UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>{code}</errorCode>\
             </UPnPError></detail></s:Fault></s:Body></s:Envelope>"
        ),
    )
}

#[derive(Clone, Debug)]
pub(crate) struct Post {
    pub path: String,
    pub action: String,
    pub body: String,
    pub sent: tokio::time::Instant,
}

#[derive(Default)]
struct Log {
    searches: usize,
    searches_by_destination: std::collections::HashMap<SocketAddr, usize>,
    gets: Vec<String>,
    posts: Vec<Post>,
}

pub(crate) struct Fake {
    /// Where the SSDP search goes.
    pub(crate) ssdp: SocketAddr,
    pub(crate) multicast: SocketAddr,
    log: Arc<Mutex<Log>>,
    /// Woken (with `notify_waiters`) each time an SSDP search is logged.
    searches_notify: Arc<Notify>,
    /// Woken (with `notify_waiters`) each time a SOAP post is logged.
    posts_notify: Arc<Notify>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for Fake {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        super::forget_search_endpoint(self.ssdp);
    }
}

impl Fake {
    pub(crate) fn searches(&self) -> usize {
        self.log.lock().unwrap().searches
    }

    pub(crate) fn searches_to(&self, destination: SocketAddr) -> usize {
        self.log
            .lock()
            .unwrap()
            .searches_by_destination
            .get(&destination)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn gets(&self) -> Vec<String> {
        self.log.lock().unwrap().gets.clone()
    }

    pub(crate) fn posts(&self) -> Vec<Post> {
        self.log.lock().unwrap().posts.clone()
    }

    /// The names of the SOAP actions asked, in order.
    pub(crate) fn actions(&self) -> Vec<String> {
        let posts = self.posts();
        posts
            .iter()
            .map(|post| {
                post.action
                    .rsplit('#')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }

    /// Waits until at least `count` SSDP searches are logged.
    pub(crate) async fn wait_for_searches(&self, count: usize) {
        loop {
            let notified = self.searches_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.searches() >= count {
                return;
            }
            notified.await;
        }
    }

    /// Waits until at least `count` SOAP posts are logged and returns them. The notification is
    /// registered (pinned and enabled) before the log is checked, so no wakeup is lost —
    /// `notify_waiters` does not store a permit.
    pub(super) async fn wait_for_posts(&self, count: usize) -> Vec<Post> {
        loop {
            let notified = self.posts_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let posts = self.posts();
            if posts.len() >= count {
                return posts;
            }
            notified.await;
        }
    }

    /// Waits for the first SOAP post to be logged.
    pub(super) async fn wait_for_post(&self) -> Post {
        self.wait_for_posts(1).await.into_iter().next().unwrap()
    }
}

pub(crate) async fn start(script: Script) -> Fake {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let http = listener.local_addr().unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let multicast = SocketAddr::new(Ipv4Addr::new(239, 255, 255, 250).into(), super::SSDP_PORT);
    let endpoint = udp.local_addr().unwrap();
    super::note_test_response_source(endpoint, script.response_source.map(Into::into));
    // The endpoint is registered before any mapping can search it, so every `search()`
    // invocation is counted from the first one on.
    super::note_search_endpoint(endpoint);
    let log = Arc::new(Mutex::new(Log::default()));
    let searches_notify = Arc::new(Notify::new());
    let posts_notify = Arc::new(Notify::new());
    let script = Arc::new(script);

    let ssdp_log = Arc::clone(&log);
    let ssdp_notify = Arc::clone(&searches_notify);
    let ssdp_script = Arc::clone(&script);
    let ssdp_endpoint = endpoint;
    let search = tokio::spawn(async move {
        let mut buffer = [0_u8; 1500];
        while let Ok((length, from)) = recv_past_reset(&udp, &mut buffer).await {
            if !buffer[..length].starts_with(b"M-SEARCH") {
                continue;
            }
            let request_destination =
                super::take_test_datagram(ssdp_endpoint, from).unwrap_or(ssdp_endpoint);
            {
                let mut log = ssdp_log.lock().unwrap();
                log.searches += 1;
                *log.searches_by_destination
                    .entry(request_destination)
                    .or_default() += 1;
            }
            ssdp_notify.notify_waiters();
            if ssdp_script.ssdp_answers
                && (ssdp_script.answer_unicast_only && request_destination == ssdp_endpoint
                    || !ssdp_script.answer_unicast_only
                        && ssdp_script
                            .answer_destination
                            .is_none_or(|destination| destination == request_destination))
            {
                if ssdp_script.oversized_junk {
                    let oversized = [b'x'; 1600];
                    let _ = udp.send_to(&oversized, from).await;
                }
                for _ in 0..ssdp_script.junk_answers {
                    let _ = udp.send_to(b"junk", from).await;
                }
                let host = ssdp_script.location_host.as_deref().unwrap_or("127.0.0.1");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\n\
Location: http://{host}:{}{}\r\n\
ST: {}\r\n\r\n",
                    http.port(),
                    ssdp_script.path,
                    ssdp_script.st
                );
                let _ = udp.send_to(reply.as_bytes(), from).await;
            }
        }
    });

    let serve_log = Arc::clone(&log);
    let serve_notify = Arc::clone(&posts_notify);
    let serve = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(connection(
                stream,
                Arc::clone(&script),
                Arc::clone(&serve_log),
                Arc::clone(&serve_notify),
            ));
        }
    });
    Fake {
        ssdp: endpoint,
        multicast,
        log,
        searches_notify,
        posts_notify,
        tasks: [search, serve],
    }
}

async fn connection(
    mut stream: TcpStream,
    script: Arc<Script>,
    log: Arc<Mutex<Log>>,
    posts_notify: Arc<Notify>,
) {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 2048];
    let (head_end, length) = loop {
        let read = stream.read(&mut chunk).await.unwrap_or(0);
        if read == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buffer).into_owned();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            break (end + 4, length);
        }
    };
    while buffer.len() < head_end + length {
        let read = stream.read(&mut chunk).await.unwrap_or(0);
        if read == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    let (head, body) = text.split_at(head_end);
    let mut request_line = head.lines().next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default();
    let path = request_line.next().unwrap_or_default().to_owned();
    if method == "GET" {
        log.lock().unwrap().gets.push(path.clone());
    }
    if !script.http_answers {
        std::future::pending::<()>().await;
    }
    let (status, reply) = if method == "GET" {
        (200, script.description.clone())
    } else {
        let action = head
            .lines()
            .find_map(|line| line.strip_prefix("SOAPAction: "))
            .unwrap_or_default()
            .trim_matches('"')
            .to_owned();
        let name = action.rsplit('#').next().unwrap_or_default().to_owned();
        log.lock().unwrap().posts.push(Post {
            path,
            action,
            body: body.to_owned(),
            sent: tokio::time::Instant::now(),
        });
        posts_notify.notify_waiters();
        if name == "AddPortMapping" && !script.soap_delay.is_zero() {
            tokio::time::sleep(script.soap_delay).await;
        }
        if script.held_action == Some(name.as_str()) {
            std::future::pending::<()>().await;
        }
        (script.soap)(&name, body)
    };
    // A scripted zero status holds just this request until the client cancels.
    if status == 0 {
        let _ = stream.read(&mut chunk).await;
        return;
    }
    let head = if script.chunked && method == "GET" {
        format!("HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            reply.len()
        )
    };
    let _ = stream.write_all(head.as_bytes()).await;
    if script.chunked && method == "GET" {
        for part in reply.as_bytes().chunks(40) {
            let _ = stream
                .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                .await;
            let _ = stream.write_all(part).await;
            let _ = stream.write_all(b"\r\n").await;
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
    } else {
        let _ = stream.write_all(reply.as_bytes()).await;
    }
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tcp_tests {
    use super::super::{delete_for, map_noting, renew};
    use super::{EXTERNAL, Script, answer, description, external_answer, fault, start};
    use crate::network::signaling::ports::mapping::{
        DEFAULT_TIMING, Gateway, RouterMapping, Transport,
    };
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const INTERNAL: u16 = 48_896;
    const LIFETIME: Duration = Duration::from_secs(7200);
    const BUDGET: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn tcp_upnp_renew_refreshes_external_ip_and_preserves_it_when_lookup_fails() {
        use crate::network::signaling::ports::mapping::{Protocol, map_upnp_noting, renew};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let _flake = crate::startup::facade::tests::Flake959Guard::new(
            "tcp_upnp_renew_external_ip_refresh",
            || {
                "UPnP TCP renewal refreshes public address and preserves it on failed lookup"
                    .to_owned()
            },
        );
        let external_lookups = Arc::new(AtomicUsize::new(0));
        let lookups = Arc::clone(&external_lookups);
        let script = Script {
            description: description(&[(
                "urn:schemas-upnp-org:service:WANIPConnection:2",
                "/ctl/IP2",
            )]),
            soap: Box::new(move |name, _| match name {
                "AddPortMapping" => (200, answer(name, "")),
                "GetSpecificPortMappingEntry" => (
                    200,
                    answer(
                        name,
                        &format!(
                            "<NewInternalClient>{LOCAL}</NewInternalClient><NewInternalPort>{INTERNAL}</NewInternalPort>"
                        ),
                    ),
                ),
                "GetExternalIPAddress" => match lookups.fetch_add(1, Ordering::SeqCst) {
                    0 | 5 => (200, external_answer()),
                    1 | 2 => (
                        200,
                        answer(
                            name,
                            "<NewExternalIPAddress>198.51.100.23</NewExternalIPAddress>",
                        ),
                    ),
                    4 => (
                        200,
                        answer(name, "<NewExternalIPAddress>0.0.0.0</NewExternalIPAddress>"),
                    ),
                    _ => fault(501),
                },
                _ => fault(401),
            }),
            ..Script::standard()
        };
        let gateway = start(script).await;
        let router = Gateway {
            address: "127.0.0.1:9".parse().unwrap(),
            upnp: gateway.ssdp,
            local: LOCAL,
        };
        let mapping = map_upnp_noting(
            router,
            INTERNAL,
            LIFETIME,
            BUDGET,
            Transport::Tcp,
            &mut None,
        )
        .await
        .unwrap();
        assert_eq!(mapping.external_ip, Some(IpAddr::V4(EXTERNAL)));
        assert_eq!(mapping.transport, Transport::Tcp);

        let mut missing_ip = mapping.clone();
        missing_ip.external_ip = None;
        let discovered = renew(router.address, router.local, &missing_ip, LIFETIME, BUDGET)
            .await
            .unwrap();
        assert_eq!(
            discovered.external_ip,
            Some("198.51.100.23".parse().unwrap())
        );

        let refreshed = renew(router.address, router.local, &mapping, LIFETIME, BUDGET)
            .await
            .unwrap();
        assert_eq!(
            refreshed.external_ip,
            Some("198.51.100.23".parse().unwrap())
        );
        let failed_refresh = renew(router.address, router.local, &refreshed, LIFETIME, BUDGET)
            .await
            .unwrap();
        assert_eq!(failed_refresh.external_ip, refreshed.external_ip);
        let no_address = renew(
            router.address,
            router.local,
            &failed_refresh,
            LIFETIME,
            BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(no_address.external_ip, failed_refresh.external_ip);
        let recovered = renew(router.address, router.local, &no_address, LIFETIME, BUDGET)
            .await
            .unwrap();
        assert_eq!(recovered.external_ip, Some(IpAddr::V4(EXTERNAL)));
        assert_eq!(external_lookups.load(Ordering::SeqCst), 6);
        assert!(failed_refresh.details.lease_deadline.is_some());
        assert_eq!(failed_refresh.protocol, Protocol::Upnp);
    }

    #[tokio::test]
    async fn tcp_upnp_add_renew_and_delete_name_tcp_and_preserve_the_assigned_port() {
        let _flake =
            crate::startup::facade::tests::Flake959Guard::new("tcp_upnp_mapping_request", || {
                "loopback UPnP gateway; TCP mapping action and internal port".to_owned()
            });
        let script = Script {
            description: description(&[(
                "urn:schemas-upnp-org:service:WANIPConnection:2",
                "/ctl/IP2",
            )]),
            soap: Box::new(|name, body| match name {
                "AddPortMapping" if body.contains("<NewExternalPort>48896</NewExternalPort>") => {
                    fault(718)
                }
                "AddPortMapping" => (200, answer(name, "")),
                "AddAnyPortMapping" => (
                    200,
                    answer(name, "<NewReservedPort>52345</NewReservedPort>"),
                ),
                "GetSpecificPortMappingEntry" => (
                    200,
                    answer(
                        name,
                        &format!(
                            "<NewInternalClient>{LOCAL}</NewInternalClient><NewInternalPort>{INTERNAL}</NewInternalPort>"
                        ),
                    ),
                ),
                "GetExternalIPAddress" => (200, external_answer()),
                "DeletePortMapping" => (200, answer(name, "")),
                _ => fault(401),
            }),
            ..Script::standard()
        };
        let gateway = start(script).await;
        let (igd, external_port, external, _) = map_noting(
            (gateway.ssdp, LOCAL, LOCAL, (INTERNAL, INTERNAL)),
            Transport::Tcp,
            LIFETIME,
            BUDGET,
            &mut None,
        )
        .await
        .unwrap();
        assert_eq!(external_port, 52_345);
        assert_eq!(external, Some(IpAddr::V4(EXTERNAL)));
        assert_eq!(
            renew(
                &igd,
                LOCAL,
                (INTERNAL, external_port),
                Transport::Tcp,
                LIFETIME,
                BUDGET,
                &mut None,
            )
            .await
            .unwrap()
            .0,
            52_345
        );
        delete_for(&igd, LOCAL, INTERNAL, external_port, Transport::Tcp, BUDGET)
            .await
            .unwrap();
        let posts = gateway.posts();
        assert!(posts.iter().any(|post| {
            post.action == "urn:schemas-upnp-org:service:WANIPConnection:2#AddPortMapping"
                && post.body.contains("<NewProtocol>TCP</NewProtocol>")
                && post
                    .body
                    .contains("<NewInternalPort>48896</NewInternalPort>")
                && post
                    .body
                    .contains("<NewExternalPort>48896</NewExternalPort>")
        }));
        assert!(posts.iter().any(|post| {
            post.action == "urn:schemas-upnp-org:service:WANIPConnection:2#AddPortMapping"
                && post.body.contains("<NewProtocol>TCP</NewProtocol>")
                && post
                    .body
                    .contains("<NewInternalPort>48896</NewInternalPort>")
                && post
                    .body
                    .contains("<NewExternalPort>52345</NewExternalPort>")
        }));
        assert!(posts.iter().any(|post| {
            post.action == "urn:schemas-upnp-org:service:WANIPConnection:2#AddAnyPortMapping"
                && post.body.contains("<NewProtocol>TCP</NewProtocol>")
                && post
                    .body
                    .contains("<NewInternalPort>48896</NewInternalPort>")
                && post.body.contains("<NewExternalPort>0</NewExternalPort>")
        }));
        assert!(posts.iter().any(|post| {
            post.action.ends_with("#GetSpecificPortMappingEntry")
                && post.body.contains("<NewProtocol>TCP</NewProtocol>")
        }));
        assert!(posts.iter().any(|post| {
            post.action == "urn:schemas-upnp-org:service:WANIPConnection:2#DeletePortMapping"
                && post.body.contains(
                    "<NewExternalPort>52345</NewExternalPort><NewProtocol>TCP</NewProtocol>",
                )
        }));
    }

    #[test]
    fn tcp_router_mapping_start_is_off_or_gated_for_loopback_and_unspecified_port() {
        let gateway = Gateway {
            address: "127.0.0.1:9".parse().unwrap(),
            upnp: "127.0.0.1:9".parse().unwrap(),
            local: LOCAL,
        };
        let setting = RouterMapping::Gateway(gateway, DEFAULT_TIMING);
        assert!(
            RouterMapping::Off
                .start_tcp("192.0.2.4:48896".parse().unwrap())
                .is_none()
        );
        assert!(
            setting
                .start_tcp("127.0.0.1:48896".parse().unwrap())
                .is_none()
        );
        assert!(setting.start_tcp("192.0.2.4:0".parse().unwrap()).is_none());
        assert!(setting.start_tcp("[::1]:48896".parse().unwrap()).is_none());
    }
}
