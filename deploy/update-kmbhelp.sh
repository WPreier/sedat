#!/bin/bash
# Update SeDat on kmbhelp from a prebuilt binary. See docs/DEPLOY_KMBHELP.md.
#
#   sudo bash update-kmbhelp.sh                      check only, changes nothing
#   sudo bash update-kmbhelp.sh --apply              back up, install, restart
#   sudo bash update-kmbhelp.sh --rollback <backup>  put the old binary back
#
# Expects `sedat` and `sedat.sha256` next to this script.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

bin=/usr/local/bin/sedat
sites=(ppc.at malama.at tfb.ppc.at)
here=$(dirname "$(realpath "$0")")
mode=${1:---check}

die() { echo "FEHLER: $*" >&2; exit 1; }

[[ $EUID == 0 ]] || die "Bitte mit sudo starten."
[[ $(hostname -s) == kmbhelp ]] || die "Dieses Skript ist nur für kmbhelp."
exec 9>/run/lock/sedat-update.lock
flock -n 9 || die "Ein anderes SeDat-Update läuft gerade."

# Side instances first, the public instance last.
mapfile -t units < <(systemctl list-units --type=service --state=active \
  --plain --no-legend 'sedat@*.service' | awk '{print $1}')
systemctl is-active --quiet sedat.service || die "sedat.service läuft nicht."
units+=(sedat.service)

config_of() {
  local name=${1#sedat@}
  if [[ $1 == sedat.service ]]; then
    echo /etc/sedat/sedat.toml
  else
    echo "/etc/sedat/instances/${name%.service}.toml"
  fi
}

# Replace the binary atomically, so a running process keeps its old file.
swap() {
  local tmp
  tmp=$(mktemp /usr/local/bin/.sedat.XXXXXXXX) || return 1
  install -m 0755 -o root -g root "$1" "$tmp" && cmp "$1" "$tmp" && mv -fT "$tmp" "$bin"
}

restart_unit() {
  local pid
  systemctl restart "$1" || return 1
  sleep 3
  systemctl is-active --quiet "$1" || return 1
  pid=$(systemctl show -p MainPID --value "$1")
  [[ $pid -gt 0 && /proc/$pid/exe -ef $bin ]] || return 1
  echo "OK  $1 läuft mit $("$bin" --version)"
}

site_status() {
  local site
  for site in "${sites[@]}"; do
    echo "$site $(curl --noproxy '*' -s --max-time 10 -o /dev/null -w '%{http_code}' \
      --resolve "$site:443:127.0.0.1" "https://$site/" || true)"
  done
}

restore() {
  local unit rc=0
  swap "$1" || die "Das alte Programm konnte nicht zurückkopiert werden: $1"
  for unit in "${units[@]}"; do
    restart_unit "$unit" || { echo "PRÜFEN: $unit läuft nicht" >&2; rc=1; }
  done
  return "$rc"
}

if [[ $mode == --rollback ]]; then
  old=${2:-}/sedat
  [[ -n ${2:-} && -f $old ]] || die "Aufruf: --rollback <Sicherungsordner>"
  echo "Zurück auf $("$old" --version)"
  restore "$old"
  site_status
  exit 0
fi
[[ $mode == --check || $mode == --apply ]] || die "Unbekannter Aufruf: $mode"

new=$here/sedat
(cd "$here" && sha256sum --quiet -c sedat.sha256) || die "Prüfsumme stimmt nicht."
chmod 0755 "$new"
echo "Installiert: $("$bin" --version)"
echo "Neu:         $("$new" --version)"
echo "Instanzen:   ${units[*]}"
for unit in "${units[@]}"; do
  config=$(config_of "$unit")
  [[ -f $config ]] || die "Konfiguration fehlt: $config"
  if grep -Eq '^[[:space:]]*h3[[:space:]]*=[[:space:]]*true' "$config"; then
    die "$config nutzt HTTP/3, dieses Programm ist ohne HTTP/3 gebaut."
  fi
  "$new" --config "$config" --validate >/dev/null || die "Konfiguration ungültig: $config"
  echo "OK  $config"
done
before=$(site_status)
echo "$before"

if [[ $mode == --check ]]; then
  echo "Prüfung bestanden. Es wurde nichts geändert. Installieren mit: --apply"
  exit 0
fi

backup=$(mktemp -d "/root/sedat-update-$(date +%Y%m%d-%H%M).XXXX")
cp -a "$bin" "$backup/sedat"
cp -a /etc/sedat "$backup/config"
echo "Sicherung: $backup"

fail() {
  echo "FEHLER: $1. Das alte Programm wird wiederhergestellt." >&2
  restore "$backup/sedat" || true
  exit 1
}
swap "$new" || fail "Das neue Programm konnte nicht installiert werden"
for unit in "${units[@]}"; do
  restart_unit "$unit" || fail "$unit startet nicht"
done
after=$(site_status)
for _ in 1 2 3; do
  [[ $after == "$before" ]] && break
  sleep 3
  after=$(site_status)
done
echo "$after"
[[ $after == "$before" ]] || fail "Eine Seite antwortet anders als vorher"
echo "Fertig. Zurück zur alten Version: sudo bash $0 --rollback $backup"
