# AI-NGFW Lab Zeek Configuration (Phase 3 / Milestone v0.1.0)
# Emit JSON logs for consistent schema normalization alongside Suricata EVE JSON.

@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl

redef LogAscii::use_json = T;

