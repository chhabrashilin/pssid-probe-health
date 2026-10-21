#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# demo — build simulated probes on a real filesystem and report on each.
#
# The unit suite proves the logic against mocks. This proves the TOOL: real
# files, real stat calls, real JSON, real exit codes, via --root.
#
#   ./demo.sh
# ---------------------------------------------------------------------------
set -uo pipefail
cd "$(dirname "$0")"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

HEALTH="./pssid-probe-health"

# Build a probe root. $1 = name, $2... = SSID profiles to actually deliver.
build_probe() { # build_probe <name> <declared-profiles-csv> [delivered-profiles-csv]
  local name="$1" declared="$2" delivered="${3:-}"
  local root="$WORK/$name"
  mkdir -p "$root/etc/pssid" "$root/etc/wpa_supplicant" "$root/sys/class/net"
  touch "$root/sys/class/net/wlan0"

  # A simulated process table: --root applies to /proc too, so the daemon
  # liveness check is exercised like every other check rather than being the
  # one thing that always fails off-probe.
  mkdir -p "$root/proc/4242"
  printf 'python3\0/usr/bin/pssid/pssid-daemon.py\0' > "$root/proc/4242/cmdline"

  local profiles_json="" batch_profiles=""
  IFS=',' read -ra decl <<< "$declared"
  for p in "${decl[@]}"; do
    profiles_json="${profiles_json:+$profiles_json,}{\"name\":\"$p\",\"ssid\":\"$p\"}"
    batch_profiles="${batch_profiles:+$batch_profiles,}\"$p\""
  done

  cat > "$root/etc/pssid/pssid_config.json" <<JSON
{
  "hosts": [{"name": "$name", "batches": ["batch_A"], "data": {"interface": "wlan0"}}],
  "host_groups": [],
  "schedules": [{"name": "s", "repeat": "*/2 * * * *"}],
  "ssid_profiles": [$profiles_json],
  "tests": [{"name": "t", "type": "http", "spec": {"url": "www.example.edu"}}],
  "jobs": [{"name": "j", "parallel": "True", "tests": ["t"], "continue-if": "false"}],
  "batches": [{
    "name": "batch_A", "priority": 1, "test_interface": "wlan0",
    "ssid_profiles": [$batch_profiles], "schedules": ["s"], "jobs": ["j"]
  }]
}
JSON

  if [[ -n "$delivered" ]]; then
    IFS=',' read -ra deliv <<< "$delivered"
    for p in "${deliv[@]}"; do
      # Deliberately realistic content, including a derived secret, so the
      # "no secrets in the report" property is demonstrated on real data.
      cat > "$root/etc/wpa_supplicant/wpa_supplicant_${p}.conf" <<CONF
network={
    ssid="$p"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="pssid-probe@example.edu"
    password=hash:8846f7eaee8fb117ad06bdd830b7586c
    phase2="auth=MSCHAPV2"
}
CONF
      chmod 0600 "$root/etc/wpa_supplicant/wpa_supplicant_${p}.conf"
    done
  fi
  echo "$root"
}

banner() { printf '\n\033[1m%s\033[0m\n%s\n' "$1" "$(printf '─%.0s' $(seq 1 ${#1}))"; }

# ---------------------------------------------------------------------------
banner "1. Healthy probe — every declared profile has a credential file"
root="$(build_probe probe-healthy "eduroam" "eduroam")"
$HEALTH --root "$root" --hostname probe-healthy
echo "exit: $?"

# ---------------------------------------------------------------------------
banner "2. THE SILENT SKIP — declares two profiles, only one delivered"
echo "This probe is up, its daemon is fine, its config is valid, and it will"
echo "quietly never test MWireless. Nothing else in pSSID detects this."
echo
root="$(build_probe probe-partial "eduroam,MWireless" "eduroam")"
$HEALTH --root "$root" --hostname probe-partial
echo "exit: $?"

# ---------------------------------------------------------------------------
banner "3. Zero-byte placeholder — the file exists but is not a config"
echo "ansible-playbook-pssid-daemon ships files/place-holder-SSID-profile as a"
echo "zero-byte file. Existence is not enough."
echo
root="$(build_probe probe-empty "eduroam" "eduroam")"
: > "$root/etc/wpa_supplicant/wpa_supplicant_eduroam.conf"
$HEALTH --root "$root" --hostname probe-empty | grep -E "wpa\.configs:|TESTING"

# ---------------------------------------------------------------------------
banner "4. Wrong hostname — the daemon exits 1 on startup"
root="$(build_probe probe-known "eduroam" "eduroam")"
$HEALTH --root "$root" --hostname some-other-name | grep -E "host\.known:|TESTING"

# ---------------------------------------------------------------------------
banner "5. Loose permissions on a credential file"
root="$(build_probe probe-perms "eduroam" "eduroam")"
chmod 0644 "$root/etc/wpa_supplicant/wpa_supplicant_eduroam.conf"
$HEALTH --root "$root" --hostname probe-perms | grep -A1 -E "wpa\.configs:"

# ---------------------------------------------------------------------------
banner "6. JSON output, and the no-secrets property on real file content"
root="$(build_probe probe-json "eduroam" "eduroam")"
out="$($HEALTH --root "$root" --hostname probe-json --json)"
echo "$out" | head -14
echo "  ..."
echo
leaked=0
for secret in "8846f7ea" "pssid-probe@example.edu" "password=" "phase2"; do
  if grep -q "$secret" <<<"$out"; then echo "  LEAKED: $secret"; leaked=1; fi
done
[[ $leaked -eq 0 ]] && echo "  verified: no credential material anywhere in the report"

# ---------------------------------------------------------------------------
banner "7. Exit codes (for cron / Nagios / a systemd timer)"
root="$(build_probe probe-ok "eduroam" "eduroam")"
$HEALTH --root "$root" --hostname probe-ok --quiet; echo "  healthy      -> exit $?"
root="$(build_probe probe-bad "eduroam,MWireless" "eduroam")"
$HEALTH --root "$root" --hostname probe-bad --quiet; echo "  missing conf -> exit $?"
root="$(build_probe probe-warn "eduroam" "eduroam")"
chmod 0644 "$root/etc/wpa_supplicant/wpa_supplicant_eduroam.conf"
$HEALTH --root "$root" --hostname probe-warn --quiet; echo "  warn only    -> exit $?"

echo
echo "demo complete"
