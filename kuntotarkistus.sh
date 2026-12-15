#!/usr/bin/env bash
# Koneen pikatarkistus IT-tukeen (Linux). Vain lukee tietoja, ei muuta mitään.
warn=0
ok()   { echo "[OK]   $1"; }
huom() { echo "[HUOM] $1"; warn=$((warn+1)); }

disk=$(df -P / | awk 'NR==2 {sub("%","",$5); print $5}')
if [ "$disk" -lt 90 ]; then ok "Levy: $disk % käytössä"; else huom "Levy lähes täynnä: $disk %"; fi

mem=$(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{printf "%d", a*100/t}' /proc/meminfo)
if [ "$mem" -gt 10 ]; then ok "Muistia vapaana $mem %"; else huom "Muisti vähissä: $mem % vapaana"; fi

if ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; then ok "Verkkoyhteys toimii"
else huom "Ping 1.1.1.1 ei onnistu (yhteys tai palomuuri)"; fi

if timeout 5 getent hosts example.com >/dev/null; then ok "Nimipalvelu toimii"
else huom "Nimipalvelu (DNS) ei vastaa"; fi

echo "Huomioita: $warn"
