#!/bin/bash
# iptables-rules.sh
# 望哨 L2 core business layer - default-deny iptables whitelist generator.
# Whitelist-only; L1 gateway CIDRs, business ports and the L3 DB proxy are
# configurable via environment variables.
#
# Key fixes vs. the original:
#   1. Hostnames are resolved to IPs BEFORE OUTPUT is set to DROP (iptables -d
#      cannot use a hostname; resolving after lockdown fails with
#      "host/network not found" and, under set -e, left the chain half-configured:
#      policy DROP but whitelist missing -> self lockout).
#   2. Docker embedded DNS 127.0.0.11 is explicitly allowed (it egresses via eth0,
#      NOT lo, so "-o lo ACCEPT" does not cover it).
#   3. Every rule is added through ipt_add so a single failure cannot abort the
#      whole script into a half-locked state.
#   4. SYN-flood rule is inserted at position 1 so rate-limited SYNs are accepted
#      and excess ones fall through to the final DROP (the old two -I ordering
#      dropped EVERY new SYN).

set -euo pipefail

# ============================================================================
# Environment defaults
# ============================================================================
L1_GATEWAY_IPS="${L1_GATEWAY_IPS:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}"
BUSINESS_PORTS="${BUSINESS_PORTS:-8080 8443 3000 5000 9090}"
L3_DB_PROXY_HOST="${L3_DB_PROXY_HOST:-10.0.2.100}"
L3_DB_PROXY_PORT="${L3_DB_PROXY_PORT:-3306}"
L3_REDIS_PROXY_HOST="${L3_REDIS_PROXY_HOST:-10.0.2.101}"
L3_REDIS_PROXY_PORT="${L3_REDIS_PROXY_PORT:-6379}"
L3_MQ_PROXY_HOST="${L3_MQ_PROXY_HOST:-10.0.2.102}"
L3_MQ_PROXY_PORT="${L3_MQ_PROXY_PORT:-5672}"
# External DNS (optional). Docker embedded DNS is always allowed separately.
ALLOWED_DNS="${ALLOWED_DNS:-8.8.8.8 8.8.4.4 114.114.114.114}"
DOCKER_DNS="${DOCKER_DNS:-127.0.0.11}"
PRIVATE_NETS="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
ALLOWED_OUTBOUND_HOSTS="${ALLOWED_OUTBOUND_HOSTS:-}"
ALLOWED_OUTBOUND_PORTS="${ALLOWED_OUTBOUND_PORTS:-}"
LOG_THROTTLE="${LOG_THROTTLE:-5/min}"
LOG_BURST="${LOG_BURST:-10}"

# ============================================================================
# Logging helpers
# ============================================================================
log_info()  { echo "[望哨-L2][iptables][INFO] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*"; }
log_warn()  { echo "[望哨-L2][iptables][WARN] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2; }
log_error() { echo "[望哨-L2][iptables][ERROR] $(date -u +'%Y-%m-%dT%H:%M:%SZ') $*" >&2; }

# ============================================================================
# Prerequisites
# ============================================================================
if ! command -v iptables >/dev/null 2>&1; then
    log_error "iptables not found; run the container with --cap-add NET_ADMIN"
    exit 1
fi
if ! iptables -L -n >/dev/null 2>&1; then
    log_error "Cannot operate iptables; NET_ADMIN capability is required"
    exit 1
fi

# ============================================================================
# Resolve hostnames to IPs BEFORE changing policies (egress is still open now).
# ============================================================================
resolve_host() {
    local h="$1" ip=""
    if printf '%s' "$h" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'; then
        printf '%s' "$h"; return 0
    fi
    ip=$(getent ahostsv4 "$h" 2>/dev/null | awk 'NR==1{print $1}')
    [ -z "$ip" ] && ip=$(getent hosts "$h" 2>/dev/null | awk 'NR==1{print $1}')
    printf '%s' "$ip"
}

# Fault-tolerant rule add: never let one bad rule abort the whole chain.
ipt_add() {
    if ! iptables "$@"; then
        log_warn "failed to add rule (skipped): iptables $*"
    fi
}

# Allow outbound TCP to a named L3 service: use resolved IP; if the hostname
# cannot be resolved, fall back to private ranges so business still works.
allow_outbound_tcp() {
    local name="$1" host="$2" ip="$3" port="$4" net
    if [ -n "$ip" ]; then
        ipt_add -A OUTPUT -d "$ip" -p tcp --dport "$port" \
            -m conntrack --ctstate NEW -j BLUESHIELD-LOG-ACCEPT
        log_info "allow OUTPUT $name -> $ip:$port (resolved from $host)"
    else
        for net in $PRIVATE_NETS; do
            ipt_add -A OUTPUT -d "$net" -p tcp --dport "$port" \
                -m conntrack --ctstate NEW -j BLUESHIELD-LOG-ACCEPT
        done
        log_warn "$name host '$host' unresolved; allowing tcp/$port toward private nets as fallback"
    fi
}

L3_DB_IP="$(resolve_host "${L3_DB_PROXY_HOST}")"
L3_REDIS_IP="$(resolve_host "${L3_REDIS_PROXY_HOST}")"
L3_MQ_IP="$(resolve_host "${L3_MQ_PROXY_HOST}")"
[ -n "${L3_DB_IP}" ]    && log_info "resolved L3 DB    ${L3_DB_PROXY_HOST} -> ${L3_DB_IP}"       || log_warn "cannot resolve L3 DB host ${L3_DB_PROXY_HOST}"
[ -n "${L3_REDIS_IP}" ] && log_info "resolved L3 Redis ${L3_REDIS_PROXY_HOST} -> ${L3_REDIS_IP}" || true
[ -n "${L3_MQ_IP}" ]    && log_info "resolved L3 MQ    ${L3_MQ_PROXY_HOST} -> ${L3_MQ_IP}"       || true

# ============================================================================
# Flush existing rules -- FILTER TABLE ONLY.
# Never flush nat/mangle/raw: Docker injects the embedded-DNS DNAT/SNAT rules
# (chains DOCKER_OUTPUT / DOCKER_POSTROUTING redirecting 127.0.0.11:53 to the
# internal resolver). Wiping them makes container name resolution time out.
# ============================================================================
log_info "flushing filter table (nat/mangle/raw left untouched for Docker DNS)..."
iptables -F
iptables -Z
# Remove only our own custom chains from a previous run (if present)
for ch in BLUESHIELD-INPUT BLUESHIELD-OUTPUT BLUESHIELD-LOG-DROP BLUESHIELD-LOG-ACCEPT; do
    iptables -X "$ch" 2>/dev/null || true
done

# ============================================================================
# Custom chains
# ============================================================================
log_info "creating custom chains..."
iptables -N BLUESHIELD-LOG-DROP   2>/dev/null || iptables -F BLUESHIELD-LOG-DROP
iptables -N BLUESHIELD-LOG-ACCEPT 2>/dev/null || iptables -F BLUESHIELD-LOG-ACCEPT

ipt_add -A BLUESHIELD-LOG-DROP \
    -m limit --limit "${LOG_THROTTLE}" --limit-burst "${LOG_BURST}" \
    -j LOG --log-prefix "[望哨-L2-DROP] " --log-level 4
ipt_add -A BLUESHIELD-LOG-DROP -j DROP

ipt_add -A BLUESHIELD-LOG-ACCEPT \
    -m limit --limit "${LOG_THROTTLE}" --limit-burst "${LOG_BURST}" \
    -j LOG --log-prefix "[望哨-L2-ACCEPT] " --log-level 6
ipt_add -A BLUESHIELD-LOG-ACCEPT -j ACCEPT

# ============================================================================
# INPUT chain: default deny
# ============================================================================
log_info "configuring INPUT chain (default deny)..."
iptables -P INPUT DROP

ipt_add -A INPUT -i lo -j ACCEPT
ipt_add -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ipt_add -A INPUT -m conntrack --ctstate INVALID -j BLUESHIELD-LOG-DROP

# ICMP (rate-limited ping + required control messages)
ipt_add -A INPUT -p icmp --icmp-type echo-request -m limit --limit 1/s --limit-burst 5 -j ACCEPT
ipt_add -A INPUT -p icmp --icmp-type echo-reply -j ACCEPT
ipt_add -A INPUT -p icmp --icmp-type destination-unreachable -j ACCEPT
ipt_add -A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT

# L1/internal gateways may reach business ports and the health port 9090
for gw_ip in ${L1_GATEWAY_IPS}; do
    for port in ${BUSINESS_PORTS}; do
        ipt_add -A INPUT -s "${gw_ip}" -p tcp --dport "${port}" \
            -m conntrack --ctstate NEW -j BLUESHIELD-LOG-ACCEPT
        log_info "allow INPUT from ${gw_ip} to business port ${port}"
    done
    ipt_add -A INPUT -s "${gw_ip}" -p tcp --dport 9090 -m conntrack --ctstate NEW -j ACCEPT
done

ipt_add -A INPUT -j BLUESHIELD-LOG-DROP

# ============================================================================
# OUTPUT chain: default deny
# ============================================================================
log_info "configuring OUTPUT chain (default deny)..."
iptables -P OUTPUT DROP

ipt_add -A OUTPUT -o lo -j ACCEPT
ipt_add -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Docker embedded DNS (egresses via eth0, must be explicit)
ipt_add -A OUTPUT -d "${DOCKER_DNS}" -p udp --dport 53 -j ACCEPT
ipt_add -A OUTPUT -d "${DOCKER_DNS}" -p tcp --dport 53 -j ACCEPT
log_info "allow Docker embedded DNS ${DOCKER_DNS}:53"

# Optional external DNS
for dns_ip in ${ALLOWED_DNS}; do
    ipt_add -A OUTPUT -d "${dns_ip}" -p udp --dport 53 -j ACCEPT
    ipt_add -A OUTPUT -d "${dns_ip}" -p tcp --dport 53 -j ACCEPT
done

# L3 proxies (resolved IPs; private-range fallback inside the helper)
[ -n "${L3_DB_PROXY_HOST}" ]    && allow_outbound_tcp "L3-DB"    "${L3_DB_PROXY_HOST}"    "${L3_DB_IP}"    "${L3_DB_PROXY_PORT}"
[ -n "${L3_REDIS_PROXY_HOST}" ] && allow_outbound_tcp "L3-Redis" "${L3_REDIS_PROXY_HOST}" "${L3_REDIS_IP}" "${L3_REDIS_PROXY_PORT}"
[ -n "${L3_MQ_PROXY_HOST}" ]    && allow_outbound_tcp "L3-MQ"    "${L3_MQ_PROXY_HOST}"    "${L3_MQ_IP}"    "${L3_MQ_PROXY_PORT}"

# Extra outbound whitelist
if [ -n "${ALLOWED_OUTBOUND_HOSTS}" ] && [ -n "${ALLOWED_OUTBOUND_PORTS}" ]; then
    for out_host in ${ALLOWED_OUTBOUND_HOSTS}; do
        out_ip="$(resolve_host "${out_host}")"
        for out_port in ${ALLOWED_OUTBOUND_PORTS}; do
            if [ -n "${out_ip}" ]; then
                ipt_add -A OUTPUT -d "${out_ip}" -p tcp --dport "${out_port}" \
                    -m conntrack --ctstate NEW -j BLUESHIELD-LOG-ACCEPT
            fi
            log_info "allow extra OUTPUT ${out_host}(${out_ip}):${out_port}"
        done
    done
fi

# NTP and ICMP egress
ipt_add -A OUTPUT -p udp --dport 123 -j ACCEPT
ipt_add -A OUTPUT -p tcp --dport 123 -j ACCEPT
ipt_add -A OUTPUT -p icmp -j ACCEPT

ipt_add -A OUTPUT -j BLUESHIELD-LOG-DROP

# ============================================================================
# FORWARD chain: default deny
# ============================================================================
log_info "configuring FORWARD chain (default deny)..."
iptables -P FORWARD DROP
ipt_add -A FORWARD -j BLUESHIELD-LOG-DROP

# ============================================================================
# Anti-attack hardening
# ============================================================================
log_info "configuring anti-attack rules..."
# SYN flood: accept new SYNs within the rate at the very top; excess SYNs do not
# match and fall through to the final DROP. (Single rule at position 1 avoids the
# inverted double -I ordering that used to drop every new connection.)
ipt_add -I INPUT 1 -p tcp --syn -m limit --limit 50/s --limit-burst 100 -j ACCEPT

# Malformed TCP flag combinations / scan traffic
ipt_add -A INPUT -p tcp --tcp-flags ALL NONE -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -p tcp --tcp-flags ALL ALL -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -p tcp --tcp-flags ALL FIN,URG,PSH -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -p tcp --tcp-flags SYN,RST SYN,RST -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -p tcp --tcp-flags SYN,FIN SYN,FIN -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -m pkttype --pkt-type broadcast -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -m pkttype --pkt-type multicast -j BLUESHIELD-LOG-DROP
ipt_add -A INPUT -s 127.0.0.0/8 ! -i lo -j BLUESHIELD-LOG-DROP

# ============================================================================
# Summary
# ============================================================================
echo ""
echo "============================================================"
echo "  望哨 L2 - iptables rules loaded"
echo "============================================================"
echo "  INPUT policy   : DROP (default deny)"
echo "  OUTPUT policy  : DROP (default deny)"
echo "  FORWARD policy : DROP (default deny)"
echo "  L1 gateways    : ${L1_GATEWAY_IPS}"
echo "  Business ports : ${BUSINESS_PORTS}"
echo "  L3 DB          : ${L3_DB_PROXY_HOST}(${L3_DB_IP}):${L3_DB_PROXY_PORT}"
echo "  Docker DNS     : ${DOCKER_DNS}:53"
echo "  Extra DNS      : ${ALLOWED_DNS}"
echo "============================================================"
input_rules=$(iptables -L INPUT -n | wc -l)
output_rules=$(iptables -L OUTPUT -n | wc -l)
echo "  INPUT rules  : ${input_rules}"
echo "  OUTPUT rules : ${output_rules}"
echo ""
log_info "all iptables rules loaded"
