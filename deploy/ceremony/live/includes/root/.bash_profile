# TRAPD root ceremony image: shown on every login.
export LANG=C.UTF-8
if [ -z "${TRAPD_BANNER_SHOWN:-}" ]; then
  export TRAPD_BANNER_SHOWN=1
  printf '\n\033[1mTRAPD Root-Zeremonie (offline)\033[0m\n'
  printf 'Image: %s\n' "$(sed -n 's/^image_id=//p' /usr/local/share/trapd-ceremony/BUILD-INFO)"
  printf 'Netzwerk-Schnittstellen: %s\n' "$(ls /sys/class/net | tr '\n' ' ')"
  printf '\n  trapd-root-ceremony generate          Root-Schlüssel erzeugen (einmalig)\n'
  printf '  trapd-root-ceremony sign-delegation   Delegation signieren\n\n'
fi
