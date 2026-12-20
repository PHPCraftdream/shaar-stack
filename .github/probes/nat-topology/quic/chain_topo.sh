# Chain group (leaf D) topology builder, sourced by run.sh ONLY for a chain
# product case (FIXTURE_PRODUCT_CASE in contract.CHAIN_CASES). It renders the
# serial-NAT plan of quic/product/network.chain_plan: six namespaces (the base
# group's off-router calibration pair is not instantiated; inner router R1 uses
# its freed slot), the Client side unchanged behind rtr-a, and the Server side
# rtr-b (outer, faces the WAN segment alone) -> rtr-c (inner) -> srv-s on the
# dedicated 10.0.3.0/24 and 10.0.4.0/24 links. Every namespace and veth goes
# through the tracked addns/mkveth helpers of run.sh, so cleanup removes
# exactly what this run created. No firewall rule is installed here: the
# controller installs the per-router product tables and the gateways, as for
# the mapped cases. Documentation-range addresses only; root only, like the
# base topology. The setup-fault control always runs case native-signal, so no
# fault injection lives here.

chain_build() {
  # Unique per-run names (prefix + role, at most 15 characters).
  NS_WAN="${PREFIX}-wan"; NS_RA="${PREFIX}-rtr-a"; NS_A="${PREFIX}-host-a"
  NS_RB="${PREFIX}-rtr-b"; NS_RC="${PREFIX}-rtr-c"; NS_SV="${PREFIX}-srv-s"
  BR_WAN="${PREFIX}br"
  IF_W0="${PREFIX}w0"; IF_RA0="${PREFIX}ra0"; IF_W1="${PREFIX}w1"; IF_RB0="${PREFIX}rb0"
  IF_HA="${PREFIX}ha"; IF_RA1="${PREFIX}ra1"; IF_RB1="${PREFIX}rb1"; IF_RC0="${PREFIX}rc0"
  IF_RC1="${PREFIX}rc1"; IF_SV0="${PREFIX}sv0"
  WAN_IP="203.0.113.10"; RA_WAN="203.0.113.1"; RA_LAN="10.0.1.1"; A_IP="10.0.1.2"
  RB_WAN="203.0.113.2"; RB_LAN="10.0.3.1"; RC_WAN="10.0.3.2"; RC_LAN="10.0.4.1"; SV_IP="10.0.4.2"

  addns "$NS_WAN"; addns "$NS_RA"; addns "$NS_A"; addns "$NS_RB"; addns "$NS_RC"; addns "$NS_SV"
  mkveth "$IF_W0" "$IF_RA0" "$NS_WAN" "$NS_RA"
  mkveth "$IF_HA" "$IF_RA1" "$NS_A" "$NS_RA"
  mkveth "$IF_W1" "$IF_RB0" "$NS_WAN" "$NS_RB"
  mkveth "$IF_RB1" "$IF_RC0" "$NS_RB" "$NS_RC"
  mkveth "$IF_RC1" "$IF_SV0" "$NS_RC" "$NS_SV"
  # WAN segment: one shared L2 bridge so the router WAN ends hear each other's
  # ARP without wan-ns forwarding (same reason as the base topology's bridge).
  ip -n "$NS_WAN" link add "$BR_WAN" type bridge
  ip -n "$NS_WAN" link set "$BR_WAN" up
  ip -n "$NS_WAN" link set "$IF_W0" master "$BR_WAN"
  ip -n "$NS_WAN" link set "$IF_W1" master "$BR_WAN"
  ip -n "$NS_WAN" addr add "$WAN_IP"/24 dev "$BR_WAN"
  ip -n "$NS_WAN" link set "$IF_W0" up
  ip -n "$NS_WAN" link set "$IF_W1" up
  # Client side (unchanged from the base topology).
  ip -n "$NS_RA" addr add "$RA_WAN"/24 dev "$IF_RA0"; ip -n "$NS_RA" link set "$IF_RA0" up
  ip -n "$NS_RA" addr add "$RA_LAN"/24 dev "$IF_RA1"; ip -n "$NS_RA" link set "$IF_RA1" up
  ip -n "$NS_A" addr add "$A_IP"/24 dev "$IF_HA"; ip -n "$NS_A" link set "$IF_HA" up
  # Server side: R2 on the WAN segment; R1 hangs off R2's 10.0.3.0/24 link.
  ip -n "$NS_RB" addr add "$RB_WAN"/24 dev "$IF_RB0"; ip -n "$NS_RB" link set "$IF_RB0" up
  ip -n "$NS_RB" addr add "$RB_LAN"/24 dev "$IF_RB1"; ip -n "$NS_RB" link set "$IF_RB1" up
  ip -n "$NS_RC" addr add "$RC_WAN"/24 dev "$IF_RC0"; ip -n "$NS_RC" link set "$IF_RC0" up
  ip -n "$NS_RC" addr add "$RC_LAN"/24 dev "$IF_RC1"; ip -n "$NS_RC" link set "$IF_RC1" up
  ip -n "$NS_SV" addr add "$SV_IP"/24 dev "$IF_SV0"; ip -n "$NS_SV" link set "$IF_SV0" up
  # Loopbacks up; defaults: hosts via their router, routers via the WAN host, R1 via R2's LAN address.
  for ns in "$NS_WAN" "$NS_RA" "$NS_A" "$NS_RB" "$NS_RC" "$NS_SV"; do ip -n "$ns" link set lo up; done
  ip -n "$NS_A" route add default via "$RA_LAN"
  ip -n "$NS_RA" route add default via "$WAN_IP"
  ip -n "$NS_RB" route add default via "$WAN_IP"
  ip -n "$NS_RC" route add default via "$RB_LAN"
  ip -n "$NS_SV" route add default via "$RC_LAN"
  # Forwarding on exactly the three owned routers.
  ip netns exec "$NS_RA" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "$NS_RB" sysctl -q -w net.ipv4.ip_forward=1
  ip netns exec "$NS_RC" sysctl -q -w net.ipv4.ip_forward=1
}
