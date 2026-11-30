#!/usr/bin/env bash
usage='Usage: ./cos trustee start
Start the official AS/KBS containers, register selected references and verify anonymous resource denial.'
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
require_root
source /etc/openshell-confidential/driver.env
service_addresses
systemctl enable --now as.service
systemctl enable --now kbs.service
systemctl is-active --quiet as.service kbs.service
code=$(curl --cacert "$KBS_CA" \
  --retry 30 --retry-connrefused --retry-delay 1 --retry-max-time 30 \
  --connect-timeout 5 --max-time 10 -sS -o /dev/null -w '%{http_code}' \
  "${KBS_URL}/kbs/v0/resource/default/bootstrap/anonymous-check")
[[ $code == 401 || $code == 403 ]] || die "KBS anonymous denial check failed: HTTP $code (expected 401 or 403)."
helpers=deployment/openshell/libexec/openshell-confidential
python3 "$helpers/configure-client.py" --url "$KBS_URL" --ca "$KBS_CA" \
  --admin-key /etc/openshell-confidential/trustee-admin.key
case "$OPENSHELL_CONFIDENTIAL_BACKEND" in
  native-kata)
    refs="${KATA_GUEST_REFERENCES:?set KATA_GUEST_REFERENCES to the trusted guest-references.py output}"
    ;;
  peerpods)
    refs="$HANDOFF/outputs/$(jq -er .references "$HANDOFF/selection.json")"
    ;;
  *) die "Unknown backend: $OPENSHELL_CONFIDENTIAL_BACKEND" ;;
esac
python3 "$helpers/register-references.py" --backend "$OPENSHELL_CONFIDENTIAL_BACKEND" --references "$refs"
printf 'Trustee ready: AS active; references registered and read back; KBS HTTPS denies anonymous access (HTTP %s).\n' "$code"
