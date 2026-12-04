# Run on the VPS via:  ssh <user>@<vps-ip> 'bash -s' < php_probe_export.sh > php_probe.txt
# Dumps every alert mentioning PHP plus PHP requests from the nginx access logs.
cd ~/decoyops-platform
echo "### ALERTS"
python3 - <<'PY'
import sqlite3, json
c = sqlite3.connect("decoyops.db"); c.row_factory = sqlite3.Row
print("# totals", tuple(c.execute("select count(*), min(received_at), max(received_at) from alerts").fetchone()))
for r in c.execute("""SELECT id, received_at, src_ip, useragent, label, source_surface, token_memo,
        document_name, signals, evidence, geo_country, geo_org, greynoise_classification, greynoise_name
    FROM alerts
    WHERE lower(coalesce(token_memo,'')||coalesce(signals,'')||coalesce(evidence,'')||coalesce(document_name,'')) LIKE '%php%'
    ORDER BY id"""):
    print(json.dumps(dict(r)))
PY
echo "### NGINX"
for f in /var/log/nginx/access.log*; do
  case "$f" in *.gz) zcat "$f" ;; *) cat "$f" ;; esac 2>&1
done | grep -iE 'php|allow_url_include|auto_prepend|invokefunction|eval-stdin|%AD'
echo "### END"
