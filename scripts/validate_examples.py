#!/usr/bin/env python3
"""Validate shipped examples against the code and each other.

CI gate for the doc/config drift class: JSON examples parse and
pass the bridge's own config/policy validation, systemd units
name the same paths as the config example, ssh flags are pinned,
and no doc claims this custom protocol is MCP or mentions
removed settings. Exits non-zero on the first mismatch class.
"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
failures = []

def check(name, cond, detail=""):
    print(("PASS" if cond else "FAIL"), name, detail)
    if not cond:
        failures.append(name)

def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()

# JSON examples parse.
config = json.loads(read("bridge/bridge-config.example.json"))
policy = json.loads(read("policy.example.json"))
check("json examples parse", True)

# Config example passes the bridge's strict validation and uses
# the production paths the systemd units provision.
sys.path.insert(0, os.path.join(ROOT, "bridge"))
os.environ.pop("WINPILOT_BRIDGE_CONFIG", None)
import importlib.util
spec = importlib.util.spec_from_file_location(
    "winpilot_bridge", os.path.join(ROOT, "bridge", "winpilot_bridge.py"))
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
try:
    validated = bridge.validate_config(config)
    check("config example validates", True)
except bridge.ConfigError as e:
    validated = {}
    check("config example validates", False, str(e))
check("config socket path", config["socket_path"] == "/run/winpilot/bridge.sock")
check("config audit path", config["audit_path"] == "/var/log/winpilot/audit.jsonl")
check("config policy path", config["policy_path"] == "/etc/winpilot/policy.json")
check("config token path", config["token_file"] == "/etc/winpilot/driver-token")
check("config upstream loopback", config["upstream_host"] == "127.0.0.1"
      and config["upstream_port"] == 18778)
check("config has no removed keys",
      not ({"ssh_socks5", "token_env"} & set(config)))

# Policy example: read-only grant for the example caller, valid
# under the bridge's own grant validation.
bridge.CFG["policy_path"] = os.path.join(ROOT, "policy.example.json")
grant = bridge.policy_grant(bridge.load_policy(), "agent")
check("policy example grant valid", grant is not None)
check("policy example read-only",
      grant is not None and grant["scope_ceiling"] == "win:read"
      and set(grant["tools"]) <= set(bridge.READ_TOOLS))

# systemd units agree with the config example.
bridge_unit = read("docs/systemd/winpilot-bridge.service")
tunnel_unit = read("docs/systemd/winpilot-tunnel.service")
for name, unit, needles in [
        ("bridge unit paths", bridge_unit,
         ["/etc/winpilot/bridge-config.json", "/run/winpilot",
          "/var/log/winpilot", "RuntimeDirectory=winpilot",
          "LogsDirectory=winpilot", "UMask=0117", "Group=winpilot",
          "PrivateTmp=yes"]),
        ("tunnel unit ssh flags", tunnel_unit,
         ["-F /dev/null", "IdentitiesOnly=yes",
          "StrictHostKeyChecking=yes", "BatchMode=yes",
          "UserKnownHostsFile=/etc/winpilot/known_hosts",
          "127.0.0.1:18778:127.0.0.1:18777", "UMask="])]:
    missing = [n for n in needles if n not in unit]
    check(name, not missing, "missing: %s" % missing)

# Docs: truthful protocol naming, no removed settings, correct
# token path and authorized_keys line, pinned ssh verification.
docs = {rel: read(rel) for rel in
        ("README.md", "SECURITY.md", "driver/README.md",
         "docs/ssh-forward.md")}
all_docs = "\n".join(docs.values())
_mcp_claims = [line for line in all_docs.splitlines()
               if re.search(r"MCP (server|bridge|tool surface)", line)
               and not re.search(r"\b(not|never|no)\b", line, re.I)]
check("no MCP server claim", not _mcp_claims, str(_mcp_claims))
check("custom protocol stated", "custom JSON-lines" in docs["README.md"]
      and "not MCP" in docs["README.md"])
check("no removed config keys in docs",
      "ssh_socks5" not in all_docs and "token_env" not in all_docs)
check("driver token path correct",
      r"%USERPROFILE%\.winpilot\winpilot-token.txt" in docs["README.md"]
      and r"%LOCALAPPDATA%\winpilot\token" not in all_docs)
check("no invented startup banner",
      "ELEVATED: NO" not in all_docs.replace("do not expect `ELEVATED:`", ""))
check("authorized_keys line consistent",
      all_docs.count('restrict,port-forwarding,permitopen="127.0.0.1:18777"') >= 3)
ssh_doc = docs["docs/ssh-forward.md"]
for flag in ("-F /dev/null", "IdentitiesOnly=yes",
             "StrictHostKeyChecking=yes", "BatchMode=yes"):
    check("ssh-forward pins %s" % flag, flag in ssh_doc)
check("ssh-forward consistent account",
      "winpilot-forward@<win-host>" in ssh_doc
      and "<win-user>" not in ssh_doc)
check("tunnel env account consistent",
      "WINPILOT_WIN_USER=winpilot-forward"
      in read("docs/systemd/tunnel.env.example"))

print("%s: %d failure(s)" % ("FAIL" if failures else "OK", len(failures)))
sys.exit(1 if failures else 0)
