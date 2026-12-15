#!/bin/sh
# IPv6 nftables rules, sourced by ssr-rules. DNS sets are shared by TCP and UDP.

# Fake-IP6 address pool; must match dns.fake-ip-range6 in clash_yaml.lua.
# Do not use an address within fc00::/7 (ULA), because the local6 set returns ULA traffic.
FAKE_IP6_RANGE="${FAKE_IP6_RANGE:-2001:2::/64}"

# br_netfilter can run inet prerouting before ipv6_rcv() orphans the skb,
# losing the TPROXY socket on bridged LAN ingress. Routed fw4 filtering still
# runs when this bridge-only compatibility hook is disabled.
ipv6_bridge_nf() {
	local knob=/proc/sys/net/bridge/bridge-nf-call-ip6tables
	local saved=/var/run/ssrplus-ipv6-bridge-nf
	local current

	# sysctl node may disappear temporarily when br_netfilter is unloaded.
	# Keep the saved value so a later stop can restore it if the node returns.
	[ -f "$knob" ] || return 0

	if [ "$1" = "start" ]; then
		# Save the original value on the first start; subsequent starts reuse it (idempotent).
		if [ ! -f "$saved" ]; then
			cat "$knob" > "$saved" || return 1
		fi

		if ! echo 0 > "$knob"; then
			# If writing fails, attempt to restore the original value.
			# Remove the saved file only if restoration succeeds; otherwise keep it for manual recovery.
			if [ -f "$saved" ] && cat "$saved" > "$knob" 2>/dev/null; then
				rm -f "$saved"
			fi
			return 1
		fi
		return 0
	fi

	# Stop branch
	[ -f "$saved" ] || return 0

	current=$(cat "$knob" 2>/dev/null) || current=""

	# If reading the knob fails or returns an empty value, keep the saved file for diagnosis and later restoration.
	if [ -z "$current" ]; then
		loger 4 "bridge-nf knob 读取异常，保留 $saved 以便恢复"
		return 1
	fi

	# Restore only if the current value is still 0 (the value we set), to avoid overwriting changes made by other components.
	if [ "$current" = "0" ]; then
		if ! cat "$saved" > "$knob"; then
			# Keep the saved file if restoration fails.
			loger 4 "Failed to restore bridge-nf-call-ip6tables from $saved"
			return 1
		fi
	fi

	rm -f "$saved" || return 1
	return 0
}

ipv6_policy_route() {
	ipv6_bridge_nf start || return 1
	ip -6 rule show 2>/dev/null | grep -q "999:.*fwmark ${FWMARK}.*lookup 999" ||
		ip -6 rule add fwmark "$FWMARK" table 999 priority 999 || return 1
	ip -6 route replace local ::/0 dev lo table 999 || return 1
	return 0
}

ipv6_policy_cleanup() {
	local rc=0
	# Remove the policy route before restoring bridge-nf, so that when bridged IPv6 processing is restored,
	# no traffic can still match this script's TPROXY policy route.
	while ip -6 rule del fwmark "$FWMARK" table 999 priority 999 2>/dev/null; do :; done
	ip -6 route del local ::/0 dev lo table 999 2>/dev/null
	ipv6_bridge_nf stop || rc=1
	return "$rc"
}

ipv6_set_elements() {
	local setname="$1" address
	shift
	for address in "$@"; do
		case "$address" in
		*:*) printf 'add element inet ss_spec %s { %s }\n' "$setname" "$address" ;;
		esac
	done
}

ipv6_policy_rules() {
	local chain="$1" target="$2"
	local runmode="${3:-${RUNMODE:-router}}"
	cat <<-RULES
		add rule inet ss_spec $chain meta mark 255 return
		add rule inet ss_spec $chain fib daddr type local return
		add rule inet ss_spec $chain ip6 daddr @local6 return
		add rule inet ss_spec $chain ip6 daddr @servers6 return
		add rule inet ss_spec $chain ip6 daddr @blacklist6 goto $target
		add rule inet ss_spec $chain ip6 daddr @blacklist_domain6 goto $target
		add rule inet ss_spec $chain ip6 daddr @whitelist6 return
		add rule inet ss_spec $chain ip6 daddr @whitelist_domain6 return
		add rule inet ss_spec $chain ip6 saddr @fplan6 goto $target
		add rule inet ss_spec $chain ip6 saddr @bplan6 return
	RULES
	case "$runmode" in
	gfw)
		echo "add rule inet ss_spec $chain ip6 daddr @china6 return"
		echo "add rule inet ss_spec $chain ip6 daddr @gfwlist6 goto $target"
		echo "add rule inet ss_spec $chain ip6 saddr @gmlan6 goto $target"
		;;
	router)
		echo "add rule inet ss_spec $chain ip6 daddr @china6 return"
		echo "add rule inet ss_spec $chain ip6 saddr @gmlan6 ip6 daddr != @china6 goto $target"
		echo "add rule inet ss_spec $chain goto $target"
		;;
	all) echo "add rule inet ss_spec $chain goto $target" ;;
	*)
		loger 3 "Unsupported IPv6 run mode: $runmode"
		return 1
		;;
	esac
	return 0
}

ipv6_lan_hook() {
	local chain="$1" proto="$2" target="$3"
	local match="" name ifname

	case "${LAN_AC_IP%%${LAN_AC_IP#?}}" in
		w|W) match="ip6 saddr @lan_ac6" ;;
		b|B) match="ip6 saddr != @lan_ac6" ;;
	esac

	if [ -z "$Interface" ]; then
		echo "add rule inet ss_spec $chain meta nfproto ipv6 meta l4proto $proto $match jump $target"
	else
		for name in $Interface; do
			ifname=$(get_real_ifname "$name") || continue
			[ -n "$ifname" ] || continue

			echo "add rule inet ss_spec $chain iifname \"$ifname\" meta nfproto ipv6 meta l4proto $proto $match jump $target"
		done
	fi
}

# Generate Fake-IP6 rules on the PREROUTING path, including Interface / LAN_AC_IP matching.
# Arguments: chain proto daddr action
ipv6_fake_ip6_hook() {
	local chain="$1" proto="$2" daddr="$3"
	shift 3
	local action="$*"
	local match="" name ifname

	case "${LAN_AC_IP%%${LAN_AC_IP#?}}" in
		w|W) match="ip6 saddr @lan_ac6" ;;
		b|B) match="ip6 saddr != @lan_ac6" ;;
	esac

	if [ -z "$Interface" ]; then
		echo "add rule inet ss_spec $chain meta nfproto ipv6 ip6 daddr $daddr meta l4proto $proto $match $action"
	else
		for name in $Interface; do
			ifname=$(get_real_ifname "$name") || continue
			[ -n "$ifname" ] || continue

			echo "add rule inet ss_spec $chain iifname \"$ifname\" meta nfproto ipv6 ip6 daddr $daddr meta l4proto $proto $match $action"
		done
	fi
}

ipv6_rules_generate() {
	local setname sid host ports china6_file
	case "${RUNMODE:-router}" in
		router|gfw|all) ;;
		*)
			loger 3 "Unsupported IPv6 run mode: ${RUNMODE:-router}"
			return 1
			;;
	esac

	for setname in china6 whitelist6 blacklist6 fplan6 bplan6 gmlan6 lan_ac6 servers6; do
		echo "add set inet ss_spec $setname { type ipv6_addr; flags interval; auto-merge; }"
	done
	for setname in gfwlist6 whitelist_domain6 blacklist_domain6; do
		echo "add set inet ss_spec $setname { type ipv6_addr; }"
	done
	cat <<-'RULES'
		add set inet ss_spec local6 { type ipv6_addr; flags interval; auto-merge; elements = { ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b:1::/48, 100::/64, 2001:db8::/32, fc00::/7, fe80::/10, ff00::/8 }; }
	RULES
	if [ -f /etc/ssrplus/china6_ssr.txt ]; then
		china6_file=$(mktemp /tmp/ssr-china6.XXXXXX) || return 1
		if ! sed -e 's/#.*//' \
			-e 's/^[[:space:]]*//' \
			-e 's/[[:space:]]*$//' \
			-e '/^$/d' /etc/ssrplus/china6_ssr.txt > "$china6_file"; then
			rm -f "$china6_file"
			loger 3 "Failed to preprocess /etc/ssrplus/china6_ssr.txt"
			return 1
		fi
		if [ -s "$china6_file" ]; then
			echo 'add element inet ss_spec china6 {'
			sed 's/$/,/' "$china6_file"
			echo '}'
		fi
		rm -f "$china6_file"
	fi
	ipv6_set_elements whitelist6 $WAN_BP_IP
	ipv6_set_elements blacklist6 $WAN_FW_IP
	ipv6_set_elements fplan6 $LAN_FP_IP
	ipv6_set_elements bplan6 $LAN_BP_IP
	ipv6_set_elements gmlan6 $LAN_GM_IP
	ipv6_set_elements lan_ac6 ${LAN_AC_IP#?}
	for sid in "$(uci_get_by_type global global_server)" "$(uci_get_by_type global udp_relay_server)"; do
		host=$(uci_get_by_name "$sid" server)
		host="${host#\[}"
		host="${host%\]}"
		[ -n "$host" ] || continue
		case "$host" in
		*:*) ipv6_set_elements servers6 "$host" ;;
		*) ipv6_set_elements servers6 $(resolveip -6 -t 3 "$host" 2>/dev/null) ;;
		esac
	done
	ports=$(echo "$PROXY_PORTS" | sed 's/-m multiport --dports //; s/:/-/g')
	cat <<-'RULES'
		add chain inet ss_spec ss_spec6_tcp
		add chain inet ss_spec ss_spec6_redirect
		add chain inet ss_spec ss_spec6_prerouting { type nat hook prerouting priority -1; policy accept; }
	RULES
	[ -z "$ports" ] || echo "add rule inet ss_spec ss_spec6_redirect tcp dport != { $ports } return"
	echo "add rule inet ss_spec ss_spec6_redirect meta l4proto tcp counter redirect to :$local_port"
	ipv6_policy_rules ss_spec6_tcp ss_spec6_redirect

	# Fake-IP6 TCP PREROUTING: must be placed before lan_hook,
	# otherwise, when the policy does not match (gfw/router mode), the default behavior may let Fake-IP6 traffic bypass the proxy.
	if [ "$ENABLE_FAKE_IP" = "1" ]; then
		ipv6_fake_ip6_hook ss_spec6_prerouting tcp "$FAKE_IP6_RANGE" "counter redirect to :$local_port"
	fi

	ipv6_lan_hook ss_spec6_prerouting tcp ss_spec6_tcp

	if [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; then
		echo 'add chain inet ss_spec ss_spec6_output { type nat hook output priority -1; policy accept; }'
		if [ "$OUTPUT" = "2" ]; then
			echo 'add rule inet ss_spec ss_spec6_output meta mark 255 return'
			# Fake-IP6 TCP OUTPUT: intercept locally generated Fake-IP6 traffic first,
			# this must precede the fib/local6/servers6 checks.
			if [ "$ENABLE_FAKE_IP" = "1" ]; then
				echo "add rule inet ss_spec ss_spec6_output meta nfproto ipv6 ip6 daddr $FAKE_IP6_RANGE meta l4proto tcp counter redirect to :$local_port"
			fi
			cat <<-'RULES'
				add rule inet ss_spec ss_spec6_output meta nfproto ipv6 fib daddr type local return
				add rule inet ss_spec ss_spec6_output ip6 daddr @local6 return
				add rule inet ss_spec ss_spec6_output ip6 daddr @servers6 return
				add rule inet ss_spec ss_spec6_output meta nfproto ipv6 meta l4proto tcp jump ss_spec6_redirect
			RULES
		else
			echo 'add rule inet ss_spec ss_spec6_output meta mark 255 return'
			if [ "$ENABLE_FAKE_IP" = "1" ]; then
				echo "add rule inet ss_spec ss_spec6_output meta nfproto ipv6 ip6 daddr $FAKE_IP6_RANGE meta l4proto tcp counter redirect to :$local_port"
			fi
			echo 'add rule inet ss_spec ss_spec6_output meta nfproto ipv6 meta l4proto tcp jump ss_spec6_tcp'
		fi
	fi

	# TCP-only / no TPROXY: UDP does not enter the proxy chain, but Fake-IP6 UDP and QUIC
	# must still be blocked in a valid filter hook. REJECT must not be placed in PREROUTING mangle.
	if [ -z "$TPROXY" ] || [ "$DISABLE_UDP_RULES" = "1" ]; then
		cat <<-'RULES'
			add chain inet ss_spec ss_spec6_udp_block
			add rule inet ss_spec ss_spec6_udp_block meta mark 255 return
			add rule inet ss_spec ss_spec6_udp_block ip6 daddr @servers6 return
		RULES
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			echo "add rule inet ss_spec ss_spec6_udp_block meta nfproto ipv6 ip6 daddr $FAKE_IP6_RANGE meta l4proto udp counter reject with icmpv6 type port-unreachable"
		fi
		cat <<-'RULES'
			add rule inet ss_spec ss_spec6_udp_block fib daddr type local return
			add rule inet ss_spec ss_spec6_udp_block ip6 daddr @local6 return
			add rule inet ss_spec ss_spec6_udp_block ip6 daddr @china6 return
			add rule inet ss_spec ss_spec6_udp_block ip6 daddr @whitelist6 return
			add rule inet ss_spec ss_spec6_udp_block ip6 daddr @whitelist_domain6 return
			add rule inet ss_spec ss_spec6_udp_block udp dport { 80, 443 } counter reject with icmpv6 type port-unreachable
			add rule inet ss_spec ss_spec6_udp_block return
			add chain inet ss_spec ss_spec6_udp_forward { type filter hook forward priority filter; policy accept; }
		RULES
		ipv6_lan_hook ss_spec6_udp_forward udp ss_spec6_udp_block
		if [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; then
			cat <<-'RULES'
				add chain inet ss_spec ss_spec6_udp_output { type filter hook output priority filter; policy accept; }
				add rule inet ss_spec ss_spec6_udp_output meta nfproto ipv6 meta l4proto udp jump ss_spec6_udp_block
			RULES
		fi
		return 0
	fi

	cat <<-'RULES'
		add chain inet ss_spec ss_spec6_udp
		add chain inet ss_spec ss_spec6_udp_proxy
		add chain inet ss_spec ss_spec6_mangle { type filter hook prerouting priority mangle; policy accept; }
		add rule inet ss_spec ss_spec6_mangle meta nfproto ipv6 udp dport 53 return
	RULES
	if [ -n "$TPROXY" ]; then
		# Fake-IP6 packets are intentionally exempt from PROXY_PORTS.
		# Their mark dispatches them into this action chain, so the
		# Fake-IP6 terminal action must precede the generic port exclusion.
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			echo "add rule inet ss_spec ss_spec6_udp_proxy ip6 daddr $FAKE_IP6_RANGE meta l4proto udp counter meta mark set $FWMARK tproxy ip6 to :$LOCAL_PORT accept"
		fi
		[ -z "$ports" ] || echo "add rule inet ss_spec ss_spec6_udp_proxy udp dport != { $ports } return"
		echo "add rule inet ss_spec ss_spec6_udp_proxy meta l4proto udp counter meta mark set $FWMARK tproxy ip6 to :$LOCAL_PORT accept"
		# Fake-IP6 UDP PREROUTING: set the mark first,
		# so the next "-m mark dispatch" rule can send the packet directly to udp_proxy,
		# bypassing the policy checks.
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			ipv6_fake_ip6_hook ss_spec6_mangle udp "$FAKE_IP6_RANGE" "meta mark set $FWMARK"
		fi
		echo "add rule inet ss_spec ss_spec6_mangle meta nfproto ipv6 meta l4proto udp meta mark $FWMARK jump ss_spec6_udp_proxy"
	fi
	ipv6_policy_rules ss_spec6_udp ss_spec6_udp_proxy
	ipv6_lan_hook ss_spec6_mangle udp ss_spec6_udp

	if [ -n "$TPROXY" ] && { [ "$OUTPUT" = "1" ] || [ "$OUTPUT" = "2" ]; }; then
		cat <<-'RULES'
			add chain inet ss_spec ss_spec6_udp_output { type route hook output priority mangle; policy accept; }
			add chain inet ss_spec ss_spec6_udp_mark
			add chain inet ss_spec ss_spec6_udp_local
			add rule inet ss_spec ss_spec6_udp_output meta nfproto ipv6 udp dport 53 return
			add rule inet ss_spec ss_spec6_udp_output meta mark 255 return
		RULES
		# Fake-IP6 UDP OUTPUT: set the mark before passing the packet to ss_spec6_udp_local,
		# otherwise, in gfw mode, a policy mismatch will leave the packet unmarked and routing will not consult table 999.
		if [ "$ENABLE_FAKE_IP" = "1" ]; then
			echo "add rule inet ss_spec ss_spec6_udp_output meta nfproto ipv6 ip6 daddr $FAKE_IP6_RANGE meta l4proto udp meta mark set $FWMARK return"
		fi
		echo 'add rule inet ss_spec ss_spec6_udp_output meta nfproto ipv6 meta l4proto udp jump ss_spec6_udp_local'
		[ -z "$ports" ] || echo "add rule inet ss_spec ss_spec6_udp_mark udp dport != { $ports } return"
		echo "add rule inet ss_spec ss_spec6_udp_mark counter meta mark set $FWMARK return"
		if [ "$OUTPUT" = "2" ]; then
			ipv6_policy_rules ss_spec6_udp_local ss_spec6_udp_mark all
		else
			ipv6_policy_rules ss_spec6_udp_local ss_spec6_udp_mark
		fi
	fi
}

# Remove only IPv6-owned chains and sets from the shared inet ss_spec table.
# Flush every chain first so inter-chain references do not block deletion.
ipv6_rules_cleanup() {
	local tmp chain setname rc=0
	local chains="ss_spec6_tcp ss_spec6_redirect ss_spec6_prerouting \
		ss_spec6_output ss_spec6_udp ss_spec6_udp_proxy \
		ss_spec6_mangle ss_spec6_udp_output ss_spec6_udp_mark \
		ss_spec6_udp_local ss_spec6_udp_block ss_spec6_udp_forward"

	local sets="china6 whitelist6 blacklist6 fplan6 bplan6 \
		gmlan6 lan_ac6 servers6 local6 gfwlist6 \
		whitelist_domain6 blacklist_domain6"

	tmp=$(mktemp /tmp/ssr-ipv6-cleanup.XXXXXX) || return 1
	for chain in $chains; do
		if $NFT list chain inet ss_spec "$chain" >/dev/null 2>&1; then
			echo "flush chain inet ss_spec $chain" >> "$tmp" || rc=1
		fi
	done
	if [ "$rc" -eq 0 ]; then
		for chain in $chains; do
			if $NFT list chain inet ss_spec "$chain" >/dev/null 2>&1; then
				echo "delete chain inet ss_spec $chain" >> "$tmp" || rc=1
			fi
		done
	fi
	if [ "$rc" -eq 0 ]; then
		for setname in $sets; do
			if $NFT list set inet ss_spec "$setname" >/dev/null 2>&1; then
				echo "delete set inet ss_spec $setname" >> "$tmp" || rc=1
			fi
		done
	fi
	if [ "$rc" -eq 0 ] && [ -s "$tmp" ]; then
		$NFT -f "$tmp" || rc=1
	fi
	rm -f "$tmp"
	return "$rc"
}

ipv6_rules_apply() {
	[ "$USE_NFT" = "1" ] && ipv6_enabled || return 0
	local rules_file
	rules_file=$(mktemp /tmp/ssr-ipv6.XXXXXX) || return 1
	if ! ipv6_rules_generate > "$rules_file" || ! $NFT -f "$rules_file"; then
		rm -f "$rules_file"
		loger 3 "Failed to install IPv6 proxy rules"
		return 1
	fi
	rm -f "$rules_file"
	if [ -n "$TPROXY" ] && [ "$DISABLE_UDP_RULES" != "1" ]; then
		if ! ipv6_policy_route; then
			loger 3 "Failed to configure IPv6 policy routing; rolling back IPv6 rules and policy state"
			ipv6_rules_cleanup || loger 4 "Failed to roll back IPv6 nftables rules"
			ipv6_policy_cleanup || loger 4 "Failed to restore IPv6 policy state"
			return 1
		fi
	fi
	return 0
}
