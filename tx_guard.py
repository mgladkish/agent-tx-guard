#!/usr/bin/env python3
"""Claude Code PreToolUse hook: stops an AI coding agent from broadcasting live blockchain
transactions or leaking secrets.

Exit 2 blocks the tool call; the reason on stderr goes back to the agent.

1. Broadcasts. cast send/publish/batch-send, cast erc20 transfer/approve/mint/burn,
   cast erc4626 deposit/mint/withdraw/redeem, the onchain Safe/Tempo write subcommands
   (safe create/propose/sign/execute, tip20, tip403, keychain, wallet upgrade/owners ...),
   any cast/forge command with --broadcast, forge script --resume, forge create/c,
   cast rpc with an eth_send*/bundle/user-op method, raw JSON-RPC send calls and signer
   sends in inline scripts, hardhat/truffle/brownie/ape run/deploy/console on a named
   live network. Global flags before the subcommand, quoted or spliced names, line
   continuations, nested bash -c / sh -c / powershell -Command / -EncodedCommand /
   cmd /c / iex / eval, base64-decoded payloads and pipes into a shell are unwrapped.
   Allowed only when every RPC target is a literal loopback URL (127.0.0.1, localhost,
   [::1]) without --flashbots or forge --multi, and each listening loopback target
   answers web3_clientVersion as anvil, hardhat or ganache.
2. Secret echoes. echo/print/Write-*/Set-Content/node -p/perl print of private-key,
   mnemonic, RPC URL, API key, token or password variables, bare PowerShell or shell
   expressions of them, unquoted heredocs and here-strings holding them; environment
   dumps (env, printenv, set, declare -p, env: drive, [System.Environment], HKCU
   Environment registry, os.environ/process.env); reading .env, key, keystore and
   shell-history files; cast wallet commands that print key material.
3. Literal secrets anywhere in the tool input (commands, file writes, agent prompts,
   MCP calls): keyed RPC or explorer URLs, URL credentials, private keys, mnemonics,
   PEM private keys, API tokens. The public Foundry/Hardhat dev keys pass.

A guardrail, not a sandbox: a script file that broadcasts internally is invisible here.
A person runs live transactions outside the agent.

If the guard itself fails, broadcast-looking and secret-looking input is blocked and
everything else passes.
"""
from __future__ import annotations

import base64
import bisect
import functools
import json
import os
import re
import socket
import sys
import time
import urllib.parse
import urllib.request

# Public dev keys of the "test test ... junk" mnemonic (anvil / hardhat accounts 0-19).
DEV_KEYS = {
    "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
    "47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
    "8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
    "92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
    "4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
    "dbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
    "2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
    "f214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897",
    "701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82",
    "a267530f49f8280200edf313ee7af6b827f2a8bce2897751d06a843f644967b1",
    "47c99abed3324a2707c28affff1267e45918ec8c3f20b8aa892e8b065d2942dd",
    "c526ee95bf44d8fc405a158bb884d9d1238d99f0612e9f33d006bb0789009aaa",
    "8166f546bab6da521a8369cab06c5d2b9e46670292d85c875ee9ec20e84ffb61",
    "ea6c44ac03bff858b476bba40716402b03e41b8e97e276d1baec7c37d42484a0",
    "689af8efa8c651a91ad287602527f3af2fe9f6501a7ac4b061667b5a93e037fd",
    "de9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0",
    "df57089febbacf7ba0bc227dafbffa9fc08a93fdc68e1e42411a14efcf23656e",
}
DEV_MNEMONIC = "test test test test test test test test test test test junk"

SHELL_TOOLS = {"Bash", "PowerShell"}
SKIP_FIELDS = {"old_string", "old_str"}  # text being removed is not being leaked

# ---------------------------------------------------------------- shell splitting
SEG_SPLIT = re.compile(r"\r?\n|;|&&|\|\||\|")
TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')


CONTINUATION_RE = re.compile(r"[\\`^][ \t]*\r?\n")  # bash \, PowerShell `, cmd ^ line continuations
SPLICE_RE = re.compile(r"\\\r?\n")  # bash joins the halves of a word split by a backslash and a newline
DESPLICE_RE = re.compile(r"''|\"\"|[\\`^](?=[A-Za-z])")  # ca''st, ca\st, c`ast, c^ast
SQUASH_RE = re.compile(r"[\"'`\\]|\s{0,8}\+\s{0,8}")  # --broad"cast", 'eth_send' + 'RawTransaction'
QUOTED = r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'"
QUOTE_SPANS_RE = re.compile(r"(?<!\\)\"(?:[^\"\\`]|[\\`].)*\"|'[^']*'")
NEST_RES = (
    re.compile(rf"(?i)(?:^|[\s;&|(`\"'])(?:ba|z|da|k|fi)?sh(?:\.exe)?\s+(?:--?[\w-]+\s+)*?-[a-zA-Z]*c[a-zA-Z]*\s+"
               rf"(?:{QUOTED}|(\S+))"),
    re.compile(rf"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?\s-(?:c|command)\s+(?:{QUOTED}|([^\n]+))"),
    re.compile(rf"(?i)\bcmd(?:\.exe)?\s+(?:/[a-z]\s+)*?/[ck]\s+(?:{QUOTED}|([^\n]+))"),
    re.compile(rf"(?i)(?:^|[\s;&|(])(?:iex|Invoke-Expression|eval)\s+(?:{QUOTED}|([^\n|;]+))"),
    re.compile(rf"(?i)(?:^|[\s;&|(])(?:ssh|watch|su|script)\s[^\n|;]{{0,400}}(?:{QUOTED})"),
)
ENCODED_RE = re.compile(r"(?i)\s-e(?:c|nc\w*)?\s+([A-Za-z0-9+/]{8,}={0,2})")
B64_HINT_RE = re.compile(r"(?i)base64\s+(?:-d|--decode|-D)\b|FromBase64String|b64decode|atob\s*\(|certutil\s+-decode")


def _b64_text(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except Exception:
        return None
    if len(raw) > 1 and not any(raw[1::2]):
        raw = raw[0::2]  # UTF-16LE (PowerShell -EncodedCommand)
    text = raw.decode("utf-8", "replace")
    return text if text and sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.9 * len(text) else None


CAPTURE_RE = re.compile(r"(?:\$\(|`|=\s*\(?)\s*[\"']?$")  # X=$(powershell -c ...) keeps the output in X


def inner_commands(cmd: str) -> list[tuple[str, bool]]:
    """(command, captured) for strings nested in bash -c, powershell -Command/-EncodedCommand, cmd /c,
    iex, eval, base64. captured: the nested output goes into a variable, not to the transcript."""
    out = []
    for rx in NEST_RES:
        for m in rx.finditer(cmd):
            inner = next((g for g in m.groups() if g is not None), "")
            captured = bool(CAPTURE_RE.search(cmd[:m.start()]) or CAPTURE_RE.search(cmd[:m.start() + 1]))
            out.append((re.sub(r'\\(["$`\\])|`(["$])', lambda x: x.group(1) or x.group(2), inner), captured))
    for m in ENCODED_RE.finditer(cmd):
        t = _b64_text(m.group(1))
        if t:
            out.append((t, False))
    if B64_HINT_RE.search(cmd):
        out += [(t, False) for t in map(_b64_text, re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", cmd)) if t]
    return out


def shell_variants(cmd: str, depth: int = 0, captured: bool = False) -> list[tuple[str, bool]]:
    """cmd as written, with line continuations joined (which character continues depends on the
    shell, so both readings are checked), and every nested command, each with its captured flag."""
    joined = list(dict.fromkeys((CONTINUATION_RE.sub(" ", cmd), SPLICE_RE.sub("", cmd))))
    out = [(text, captured) for text in dict.fromkeys((cmd, *joined))]
    if depth < 3:
        for text in joined:
            for inner, cap in inner_commands(text):
                if inner and inner != text:
                    out += shell_variants(inner, depth + 1, captured or cap)
    return out


def segments(cmd: str) -> list[str]:
    return [seg for seg, _ in split_segments(cmd)]


def split_segments(cmd: str) -> list[tuple[str, str]]:
    """(segment, separator after it). Split on ; && || | and newlines, but not inside $(...) (its body is
    one command's argument). An unbalanced $( (for example quoted text) falls back to the plain split."""
    ends = [(m.start(), m.end(), m.group(0)) for m in SEG_SPLIT.finditer(cmd)] + [(len(cmd), len(cmd), "")]
    starts = [0] + [end for _, end, _ in ends]
    naive = [(cmd[a:b].strip(), sep) for a, (b, _, sep) in zip(starts, ends) if cmd[a:b].strip()]
    if "$(" not in cmd:
        return naive
    out, depth, start, i, n = [], 0, 0, 0, len(cmd)
    while i < n:
        if cmd.startswith("$(", i):
            depth, i = depth + 1, i + 2
            continue
        if depth:
            depth += {"(": 1, ")": -1}.get(cmd[i], 0)
            i += 1
            continue
        m = SEG_SPLIT.match(cmd, i)
        if m:
            out.append((cmd[start:i], m.group(0)))
            start = i = m.end()
            continue
        i += 1
    out.append((cmd[start:], ""))
    return naive if depth else [(s.strip(), sep) for s, sep in out if s.strip()]


def leading_word(seg: str) -> str:
    for tok in (m.group(0) for m in TOKEN_RE.finditer(seg)):
        t = tok.strip("\"'`()")
        if not t or t in ("&", ".", "sudo", "time", "exec", "command", "call", "@"):
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):  # VAR=value prefix
            continue
        return command_name(t)
    return ""


def command_name(word: str) -> str:
    base = re.split(r"[\\/]", word.strip("\"'`(){}@"))[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)


@functools.lru_cache(maxsize=64)
def _seg_starts(text: str) -> list[int]:
    return [0] + [m.end() for m in SEG_SPLIT.finditer(text)]


def segment_start(text: str, pos: int) -> int:
    starts = _seg_starts(text)
    return starts[bisect.bisect_right(starts, pos) - 1]


def segment_word_at(text: str, pos: int) -> str:
    return leading_word(text[segment_start(text, pos):pos + 64])


REST_WINDOW = 4000  # flags of one command never run this long; keeps flood inputs linear


def rest_of_segment(text: str, start: int) -> str:
    m = SEG_SPLIT.search(text, start, start + REST_WINDOW)
    return text[start:m.start()] if m else text[start:start + REST_WINDOW]


# ---------------------------------------------------------------- layer 1: broadcasts
URL_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s'\"`<>|;,)]+")
LOOPBACK_RE = re.compile(r"(?i)^(?:https?|wss?)://(?:127(?:\.\d{1,3}){3}|localhost|\[::1\])(?::\d+)?(?:[/?#]|$)")
RPC_FLAG_RE = re.compile(r"(?:--rpc-url|--fork-url|--eth-rpc-url|--url)(?:=|\s+)(\"[^\"]*\"|'[^']*'|\S+)")
SHORT_RPC_RE = re.compile(r"(?:^|\s)-[rf]\s+(\"[^\"]*\"|'[^']*'|\S+)")
ETH_RPC_ASSIGN_RE = re.compile(r"(?i)\b(?:FOUNDRY_)?ETH_RPC_URL\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s;&|]+)")
RPC_VAR_RE = re.compile(r"(?i)(?:\$\{?|\$env:|%|environ(?:\.get)?\s*[\[(]\s*['\"]|getenv\s*\(\s*['\"]|process\.env\.|"
                        r"process\.env\[\s*['\"])([A-Za-z0-9_]*(?:RPC|URL|NODE|ENDPOINT|PROVIDER|ALCHEMY|INFURA|"
                        r"QUI?C?KNODE|HTTP|WSS?)[A-Za-z0-9_]*)")

TOOL_RE = re.compile(r"(?i)(?:^|[\s\"'`&;|(/\\=,{])(cast|forge)(?:\.exe)?[\"']?(?=[\s\"'`,);]|$)")
HARDHAT_RE = re.compile(r"(?i)(?:^|[\s\"'`&;|(/\\])(hardhat|truffle|brownie|ape)(?:\.cmd|\.exe)?(?=[\s\"'`]|$)")
HH_TASKS = {"hardhat": {"run", "deploy", "console", "ignition"}, "truffle": {"migrate", "deploy", "exec", "console"},
            "brownie": {"run", "console"}, "ape": {"run", "console"}}
NETWORK_RE = re.compile(r"(?i)--network(?:=|\s+)([\w:.-]+)")
HH_ENV_NET_RE = re.compile(r"(?i)\bHARDHAT_NETWORK\s*=\s*['\"]?([\w:.-]+)")
LOCAL_NETWORKS = {"hardhat", "localhost", "anvil", "local", "fork", "development", "ganache", "foundry"}
HTTP_CLIENT_RE = re.compile(r"(?i)\b(?:curl|wget|Invoke-RestMethod|irm|Invoke-WebRequest|iwr|httpie|xh|nc|ncat|socat|"
                            r"telnet|websocat|wscat|openssl\s+s_client)\b")
PIPED_SHELL_RE = re.compile(r"(?i)\|\s*(?:sudo\s+)?(?:xargs\b[^|]*?\s)?(?:(?:ba|z|da|k)?sh|iex|invoke-expression|pwsh|"
                            r"powershell|cmd)(?:\.exe)?\b|\|\s*(?:python3?|py|node|perl|ruby)(?:\.exe)?(?:\s+-)?\s*(?:$|[|;&)])|"
                            r"\|\s*(?:npx\s+)?hardhat\s+console")
SUBSHELL_RE = re.compile(r"\$\(|`|<\(|(?:^|\s)\(|-exec(?:dir)?\b|-ok\b|\bsystem\s*\(")
HELP_RE = re.compile(r"(?:^|\s)(?:--help|-h)(?=\s|$)")
VALUE_FLAGS = {"-j", "--threads", "--jobs", "--profile", "--color", "--rpc-url", "-r", "--fork-url", "-f", "--from",
               "--private-key", "--account", "--keystore", "--password", "--chain", "-c", "--etherscan-api-key", "-e",
               "--mnemonic", "--mnemonic-index", "--sender", "--network", "--config", "--value", "--gas-limit", "--nonce"}

SEND_METHOD_RE = re.compile(
    r"(?i)\b(?:eth|personal|wallet|mev|flashbots|bundler|pm)_send\w*|eth_sendBundle|"
    r"send_raw_transaction|sendRawTransaction|sendSignedTransaction|broadcast_?Transaction|\bsend_?transaction\s*\(|"
    r"sendTransaction\s*\(|\.transact\s*\(|writeContract\s*\(|deployContract\s*\(|signAndSend|"
    r"\bnew\s+(?:ethers\.)?Wallet\s*\(|createWalletClient\s*\(|\.send\s*\(\s*\{\s*from|\.deploy\s*\(")
READER_WORDS = {"grep", "rg", "ag", "findstr", "select-string", "sls", "git", "cat", "type", "get-content",
                "gc", "less", "more", "head", "tail", "sed", "awk", "wc", "ls", "dir", "find", "get-childitem",
                "gci", "echo", "write-host", "write-output", "printf", "code", "notepad"}

CAST_SEND = {"send", "s", "publish", "p", "batch-send", "bs"}
CAST_ERC20 = {"erc20-token", "erc20"}
ERC20_SEND = {"transfer", "t", "send", "approve", "a", "mint", "m", "burn", "bu"}
CAST_VAULT = {"erc4626", "vault"}
VAULT_SEND = {"deposit", "mint", "withdraw", "redeem"}
CAST_GROUP_SEND = (  # foundry 1.10 onchain write subcommands (Safe service, Tempo)
    ({"safe"}, {"create", "propose", "sign", "execute", "add-delegate", "remove-delegate"}),
    ({"tip20-token", "tip20"}, {"create", "c", "logo-set", "grant-role", "revoke-role"}),
    ({"tip403"}, {"create", "whitelist", "blacklist"}),
    ({"keychain", "kc"}, {"authorize", "auth", "revoke", "burn-witness", "ul", "update-limit", "ss", "set-scope",
                          "rs", "remove-scope"}),
    ({"storage-credits", "sc"}, {"set-mode", "set-budget"}),
    ({"receive-policy"}, {"set", "claim"}),
    ({"virtual-address", "vaddr"}, {"create"}),
    ({"tempo"}, {"zone", "login"}),
)
WALLET_KEY_PRINT = {"new", "n", "new-mnemonic", "nm", "private-key", "pk", "decrypt-keystore", "dk", "vanity", "va"}


def positionals(rest: str, n: int = 3) -> list[str]:
    """First n non-flag words of rest (quotes, commas and parens dropped; known value flags skip their value)."""
    out, skip = [], False
    for w in (m.group(0) for m in re.finditer(r"[^\s\"'`,()\[\]]+", rest)):
        if skip:
            skip = False
            continue
        if w.startswith("-") and len(w) > 1:
            skip = "=" not in w and w.lower() in VALUE_FLAGS
            continue
        out.append(w.lower())
        if len(out) >= n:
            break
    return out + [""] * (n - len(out))


LEGACY_FLAG_SUB_RE = re.compile(  # cast --to-dec $X: the flag is the (read-only) subcommand
    r"(?i)\s*--(?!json\b|color\b|profile\b|threads\b|md\b|quiet\b|verbosity\b)[a-z][\w-]*\s")


def cast_action(p: list[str], rest: str) -> str | None:
    sub, s2, s3 = p[0], p[1], p[2]
    if re.match(r"[$%][A-Za-z_{(@*]|@[A-Za-z_]", sub) and not LEGACY_FLAG_SUB_RE.match(rest):
        return f"cast with a variable subcommand ({sub})"
    if sub in CAST_SEND:
        return f"cast {sub}"
    if sub in ("rpc", "rp") and SEND_METHOD_RE.search(rest):
        return "cast rpc with a send method"
    if sub in CAST_ERC20 and (s2 in ERC20_SEND or (s2 == "permit" and "--broadcast" in rest)):
        return f"cast {sub} {s2}"
    if sub in CAST_VAULT and s2 in VAULT_SEND:
        return f"cast {sub} {s2}"
    for groups, subs in CAST_GROUP_SEND:
        if sub in groups and s2 in subs:
            return f"cast {sub} {s2}"
    if sub in ("wallet", "w") and (s2 == "upgrade" or (s2 == "owners" and s3 in ("add", "remove", "rm", "threshold"))
                                   or (s2 == "session" and s3 == "revoke")):
        return f"cast wallet {s2}"
    if sub in ("keychain", "kc") and s2 == "policy" and s3 in ("add-call", "set-limit", "remove-target"):
        return f"cast keychain policy {s3}"
    if "--broadcast" in rest:
        return f"cast {sub} --broadcast"
    return None


def forge_action(p: list[str], rest: str) -> str | None:
    if p[0] == "script" and re.search(r"--broadcast\b|--resume\b", rest):
        return "forge script --broadcast"
    if p[0] in ("create", "c") and "--broadcast" in rest:
        return "forge create --broadcast"
    if "--broadcast" in rest:
        return f"forge {p[0]} --broadcast"
    return None


FORK_CHEAT_RE = re.compile(r"\b(?:createSelectFork|createFork|selectFork)\s*\(")
SCRIPT_PATH_RE = re.compile(r"\"([^\"]+?\.sol)\"|'([^']+?\.sol)'|([^\s\"'`]+?\.sol)\b")
CWD = ""  # the hook input's cwd, set by evaluate()


def script_forks(rest: str) -> str | None:
    """forge script broadcasts each transaction to the RPC of the fork active at that moment, so a
    script that switches to a foundry.toml endpoint goes live whatever --rpc-url says."""
    m = SCRIPT_PATH_RE.search(rest)
    if not m:
        return None
    name = next(g for g in m.groups() if g)
    path = re.sub(r"^/([a-zA-Z])/", r"\1:/", name)  # Git Bash /c/... paths
    if not os.path.isabs(path):
        path = os.path.join(CWD or ".", path)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read(1_000_000)
    except OSError:
        return None
    if FORK_CHEAT_RE.search(text):
        return (f"forge script --broadcast of {name}, which switches forks (createSelectFork/selectFork): "
                "its transactions go to that fork's live RPC whatever --rpc-url says.")
    return None


LATER_WINDOW = 2_000  # how far ahead to look for the run of a script that was just written
WRITTEN_RE = re.compile(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?([^\s\"'|;&<>]+)")


def runs_written_file(head: str, later: str) -> bool:
    """later runs the file that head writes: echo ... > s.sh; bash s.sh"""
    m = WRITTEN_RE.search(head)
    name = re.split(r"[\\/]", m.group(1))[-1] if m else ""
    return bool(name) and name in later and bool(re.search(
        rf"(?:(?:^|[\n;&|(])[ \t]*|\b(?:(?:ba|z|da|k)?sh|source|python3?|node|pwsh)\s+(?:-\S+\s+){{0,5}})[\"']?"
        rf"(?:[^\s\"';&|]{{0,200}}[\\/])?{re.escape(name)}(?![\w.-])", later))


def reader_exempt(text: str, pos: int, piped_shell: bool) -> bool:
    """A grep/git/echo/... segment only mentions the command, unless it runs it (pipe into a shell,
    $(...), backticks, PowerShell (...), find -exec, awk system(), a script written and then run)."""
    if piped_shell or segment_word_at(text, pos) not in READER_WORDS:
        return False
    rest = rest_of_segment(text, pos)
    if ">" in rest and runs_written_file(rest, text[pos + len(rest):pos + len(rest) + LATER_WINDOW]):
        return False
    return not SUBSHELL_RE.search(text, max(segment_start(text, pos), pos - REST_WINDOW), pos)


def classify_target(value: str) -> str:
    v = value.strip().strip("\"'")
    if v.startswith(("$", "%")) or "${" in v or "$(" in v:
        return "var"
    if re.match(r"(?i)^(?:https?|wss?)://", v):
        return "loop" if LOOPBACK_RE.match(v) else "live"
    return "alias"  # foundry.toml rpc_endpoints alias or unknown


def rpc_targets(rest: str, whole: str) -> list[tuple[str, str]]:
    vals = [m.group(1) for m in RPC_FLAG_RE.finditer(rest)]
    for m in SHORT_RPC_RE.finditer(rest):
        v = m.group(1).strip("\"'")
        if v.startswith(("$", "%", "http", "ws")):
            vals.append(m.group(1))
    vals += [m.group(1) for m in ETH_RPC_ASSIGN_RE.finditer(whole)]
    out = [(v.strip().strip("\"'"), classify_target(v)) for v in vals]
    if re.search(r"--flashbots\b", rest):  # overrides --rpc-url with the Flashbots Protect endpoint
        out.append(("https://rpc.flashbots.net/fast (--flashbots)", "live"))
    return out


STARTED = time.monotonic()


@functools.lru_cache(maxsize=None)
def probe_local(url: str) -> str:
    """'free' when the connection is refused, 'dev' for anvil/hardhat/ganache, 'unknown' when the port
    cannot be checked, else 'other'."""
    if time.monotonic() - STARTED > 5:  # several slow ports must not outlast the hook timeout
        return "unknown"
    try:
        u = urllib.parse.urlsplit(re.sub(r"(?i)^ws", "http", url))
        host = (u.hostname or "127.0.0.1").strip("[]")
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:  # http://127.0.0.1:85455 has no such port
        return "unknown"
    try:
        # Windows takes about 2 s to report a refused port, so a shorter timeout would hide the refusal.
        with socket.create_connection((host, port), timeout=4.0, all_errors=True):
            pass
    except ExceptionGroup as errors:  # one error per address: localhost is both ::1 and 127.0.0.1
        return "free" if all(isinstance(e, ConnectionRefusedError) for e in errors.exceptions) else "unknown"
    except OSError:
        return "unknown"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "web3_clientVersion", "params": []}).encode()
    req = urllib.request.Request(f"{u.scheme}://{u.netloc}{u.path or '/'}", data=body,
                                 headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=2.0) as r:
            version = str(json.loads(r.read(65536).decode("utf-8", "replace")).get("result", ""))
    except Exception:
        return "other"
    return "dev" if re.search(r"(?i)anvil|hardhat|ganache", version) else "other"


def broadcast_verdict(what: str, targets: list[tuple[str, str]]) -> str | None:
    if not targets:
        return (f"{what} with no explicit RPC target (cast falls back to ETH_RPC_URL or foundry.toml). "
                "Pass a literal --rpc-url http://127.0.0.1:<anvil-port>.")
    for value, kind in targets:
        if kind == "live":
            return f"{what} aimed at a live endpoint ({redact(value)})."
        if kind == "var":
            return (f"{what} with an RPC variable ({value}) that may hold a live endpoint. "
                    "Use a literal http://127.0.0.1:<anvil-port>.")
        if kind == "alias":
            return f"{what} with RPC alias '{value}' (resolves through foundry.toml to a live endpoint)."
    for value, _ in targets:
        state = probe_local(value)
        if state == "unknown":
            return (f"{what} to {value}: the check for a local dev chain timed out or failed, so the target is unknown. "
                    "Start anvil and retry.")
        if state == "other":
            return (f"{what} to {value}, which is not answering as anvil/hardhat/ganache "
                    "(a local forwarder to a live chain would look like this).")
    return None


def is_local_net(net: str) -> bool:
    return any(p in LOCAL_NETWORKS or p.endswith("-fork") for p in net.lower().split(":"))


def blank_data_heredocs(cmd: str) -> str:
    """Blank heredoc bodies that cat/tee only write to a file (data, not commands). Bodies fed to a shell,
    python or a pipe stay, and so do scripts that the same command runs."""
    def sub(m: re.Match) -> str:
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        head = cmd[line_start:m.start(3)]
        if leading_word(head) in ("cat", "tee") and "|" not in head and not runs_written_file(
                head, cmd[m.end():m.end() + LATER_WINDOW]):
            return m.group(0)[:m.start(3) - m.start()] + "\n" * m.group(3).count("\n") + m.group(0)[m.end(3) - m.start():]
        return m.group(0)
    return HEREDOC_RE.sub(sub, cmd) if "<<" in cmd else cmd


def join_quoted(text: str) -> str:
    """text with separators and help flags inside quoted arguments blanked: 'a;b' does not end a command and
    'x -h y' is not a help request. A quoted string that holds a command itself keeps its separators."""
    def sub(m: re.Match) -> str:
        quote, body = m.group(0)[0], m.group(0)[1:-1]
        if TOOL_RE.search(body) or HARDHAT_RE.search(body):
            return quote + join_quoted(body) + quote
        return quote + HELP_RE.sub(" ", SEG_SPLIT.sub(" ", body)) + quote
    return QUOTE_SPANS_RE.sub(sub, text)


SHELL_INPUT_RE = re.compile(r"(?i)(?<![\w.-])(?:(?:ba|z|da|k|fi|s)?sh|pwsh|powershell|cmd|wsl)(?![\w.-])")
BACKTICKS_RE = re.compile(r"('[^']*')|`([^`]*)`")
# & between commands and the braces of a block, but not 2>&1, ${X}, {} or a {a,b} list
BLOCK_RE = re.compile(rf"({QUOTE_SPANS_RE.pattern})|(?<![&<>|])&(?![&>])|"
                      r"(?<![$\w.,@{}])\{(?![{},]|[^\s{},]*,[^\s{}]*\})|(?<=[\s;])\}")


def shell_text(cmd: str) -> str:
    """cmd with quoted separators and heredoc text blanked (unless a shell runs that text), `x` and <(x) written
    as $(x), and a semicolon for & and for the braces of a block."""
    def heredoc(m: re.Match) -> str:
        if SHELL_INPUT_RE.search(cmd[cmd.rfind("\n", 0, m.start()) + 1:m.start(3)]):
            return m.group(0)
        return cmd[m.start():m.start(3)] + cmd[m.end(3):m.end()]
    text = without_comments(HEREDOC_RE.sub(heredoc, cmd) if "<<" in cmd else cmd)
    text = BACKTICKS_RE.sub(lambda m: m.group(1) or f"$({m.group(2)})", text)
    text = join_quoted(text).replace("|&", "|").replace("<(", "$(")
    return BLOCK_RE.sub(lambda m: m.group(1) or ";", text)


def check_broadcast(cmd: str) -> str | None:
    cmd = blank_data_heredocs(cmd)
    piped_shell = bool(PIPED_SHELL_RE.search(cmd))
    for m in TOOL_RE.finditer(cmd):
        if reader_exempt(cmd, m.start(1), piped_shell):
            continue
        rest = rest_of_segment(cmd, m.end())
        p = positionals(rest)
        what = cast_action(p, rest) if m.group(1).lower() == "cast" else forge_action(p, rest)
        if what and HELP_RE.search(rest):
            continue
        if what and re.search(r"--multi\b", rest):
            return f"{what} --multi broadcasts to every chain the script forks (foundry.toml endpoints)."
        if what:
            reason = broadcast_verdict(what, rpc_targets(rest, cmd)) or (
                what.startswith("forge script") and script_forks(rest))
            if reason:
                return reason
    for m in HARDHAT_RE.finditer(cmd):
        if reader_exempt(cmd, m.start(1), piped_shell):
            continue
        tool, rest = m.group(1).lower(), rest_of_segment(cmd, m.end())
        p = positionals(rest)
        if p[0] not in HH_TASKS[tool] or (p[0] == "ignition" and p[1] != "deploy"):
            continue
        net = NETWORK_RE.search(rest) or HH_ENV_NET_RE.search(cmd)
        if net and not is_local_net(net.group(1)):
            return f"{tool} {p[0]} on network '{net.group(1)}'."
    piped_http = bool(SEND_METHOD_RE.search(cmd) and HTTP_CLIENT_RE.search(cmd))
    for seg in segments(cmd):
        if not SEND_METHOD_RE.search(seg) or (leading_word(seg) in READER_WORDS and not piped_http
                                              and not piped_shell and not SUBSHELL_RE.search(seg)):
            continue
        targets = [(u, "loop" if LOOPBACK_RE.match(u) else "live") for u in URL_RE.findall(cmd)]
        targets += [(f"${v}", "var") for v in RPC_VAR_RE.findall(cmd)]
        reason = broadcast_verdict("inline transaction send", targets)
        if reason:
            return reason
    return None


# ---------------------------------------------------------------- layer 2: secret echoes
SECRET_NAME_RE = re.compile(
    r"(?i)^(?:\w*(?:RPC|ALCHEMY|INFURA|QUI?C?KNODE|MNEMONIC|SEED_?PHRASE|PRIVATE_?KEY|PRIV_?KEY|API_?KEY|SECRET|"
    r"PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL)\w*|(?:[A-Za-z0-9]+_)*(?:PK|SK|KEYS?|TOKEN|PAT)(?:_\d+)?)$")
MIXED_SECRET_RE = re.compile(  # $private_key, $rpcUrl: whole names only, so $token, $key, $api_url stay ordinary
    r"(?i)^(?:\w+_)?(?:priv(?:ate)?_?key|mnemonic|seed_?phrase|rpc_?url|api_?key|secret(?:_?key)?|password|passwd|"
    r"passphrase|(?:access|auth|api)_?token)$")
VAR_REF_RES = (  # the first SHELL_REFS are shell expansions (literal inside '...'), the rest are code lookups
    re.compile(r"(?i)\$\{?env:([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\$\{?!?([A-Za-z_][A-Za-z0-9_]*)\}?"),
    re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%"),
    re.compile(r"!([A-Za-z_][A-Za-z0-9_]*)!"),
    re.compile(r"(?i)(?:environ(?:\.get)?\s*[\[(]|getenv\s*\(|GetEnvironmentVariable\s*\(|process\.env\[|\bENV\[|"
               r"\bvm\.env\w*\s*\(|Deno\.env\.get\s*\()\s*['\"]([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"(?i)process\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"(?i)(?<![$\w{])env:([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\$ENV\{\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)"),
)
SHELL_REFS = 4
ECHO_WORDS = {"echo", "printf", "print", "write-output", "write-host", "write", "out-host", "printenv", "cat", "tee",
              "write-information", "write-warning", "write-error", "write-verbose", "write-debug", "out-file",
              "set-content", "add-content", "tee-object", "set-clipboard", "clip", "puts"}
PRINT_CALL_RE = re.compile(r"(?i)\bprint\b|\bpprint\s*\(|console\.\w+\s*\(|sys\.std(?:out|err)\.write|\bputs\b|"
                           r"Write-(?:Host|Output|Information|Warning|Error|Verbose|Debug)\b|\[Console\]::(?:Write|Out)|"
                           r"\becho\b|(?<!-)\bprintf\b|\bnode(?:\.exe)?\s+(?:-\S+\s+){0,9}?(?:-p|--print|-pe)\b|"
                           r"\b(?:logging|logger|log)\.(?:info|debug|warning|warn|error|critical)\s*\(|"
                           r"\b(?:Out-File|Set-Content|Add-Content|Tee-Object|tee|Set-Clipboard)\b|<<<")
ENV_DUMP_RE = re.compile(r"(?i)^(?:(?:sudo|time|nohup|command|exec|then|do|else|if|while|until|timeout\s+\S+|"
                         r"nice(?:\s+-n\s+\S+)?|env(?:\s+\w+=\S*)+)\s+)*"
                         r"(?:env(?:\s+-(?:0|-null))*|printenv(?:\s+-(?:0|-null))*|set(?:\s+[A-Za-z_]\w*)?|"
                         r"export(?:\s+-p)?|declare\s+-x|(?:declare|typeset)\s+-[a-zA-Z]*p[a-zA-Z]*(?:\s+\S+)*|"
                         r"(?:docker|docker-compose|podman|kubectl)\s(?=(?:.*\s)?(?:exec|run)\s).*\s(?:env|printenv)|"
                         r"(?:ssh|wsl)\s(?:.*\s)?(?:env|printenv)|"
                         r"\[(?:System\.)?Environment\]::GetEnvironmentVariables\s*\(.*)$")
ENV_LOOP_RE = re.compile(r"\bfor\s[^\n]{1,80}\bin\s+(?:sorted\()?os\.environ\b[^\n]{0,60}\n[^\n]{0,200}\bprint\s*\(")
TRACE_RE = re.compile(r"set\s(?:\S+\s+)*?(?:([-+])[a-zA-Z]*x|([-+])o\s+xtrace)")  # set -ex, set -o xtrace, set +x
TRACED_SHELL_RE = re.compile(r"(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*[xv]")  # bash -x file
SOURCED_RE = re.compile(r"(?:source|\.|(?:ba|z|da|k)?sh)\s")
INDIRECT_RE = re.compile(r"\$\{!\w+\}")
DESTRUCTURED_RE = re.compile(r"\{([^{}]{0,400})\}\s*=\s*process\.env\b")  # const {PRIVATE_KEY} = process.env
ENV_DUMP_ANY_RE = re.compile(r"(?i)\[(?:System\.)?Environment\]::GetEnvironmentVariables\s*\(|"
                             r"(?-i:\bENVIRON\b)(?!\s*\[\s*\")|"  # awk
                             r"(?<![\"'] in )\bos\.environ\b(?!\s*(?:\[|\.get\s*\(|\.setdefault|\.pop|\.keys\s*\())|"
                             r"dict\(\s*os\.environ\s*\)|JSON\.stringify\(\s*process\.env\s*\)|\bprocess\.env\b(?!\s*[.\[])|"
                             r"%ENV\b|\bENV\.(?:to_h|to_a|each|inspect)\b")
ENV_DRIVE_RE = re.compile(r"(?i)(?:^|[\s(;&|])(?:Get-ChildItem|gci|ls|dir|Get-Item|gi|Get-Content|gc|cat|type|"
                          r"Get-ItemProperty|gp|Get-ItemPropertyValue|gpv|Copy-Item|cpi)\b[^|;\n]*?(?<![$\w{:])env:")
REG_ENV_RE = re.compile(r"(?i)(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE):?\\+(?:SYSTEM\\+CurrentControlSet\\+"
                        r"Control\\+Session Manager\\+)?Environment\b|Win32_Environment|\bwmic\s+environment")
PRINTENV_RE = re.compile(r"(?i)\bprintenv\s+([A-Za-z_]\w*)")
READ_WORDS = {"cat", "type", "get-content", "gc", "more", "less", "head", "tail", "bat", "nl", "strings", "xxd",
              "od", "sed", "awk", "grep", "rg", "findstr", "select-string", "sls", "copy", "cp", "base64", "sort",
              "uniq", "cut", "tac", "rev", "paste", "column", "jq", "diff", "fc", "comp", "iconv", "certutil",
              "copy-item", "cpi", "import-csv", "hexdump", "xargs", "ln", "mklink", "new-item", "ni", "ag", "egrep",
              "fgrep", "zgrep", "batcat", "format-hex", "fhx", "fold", "fmt", "expand", "unexpand", "pr", "comm", "join",
              "tr", "dd", "shuf", "gawk", "mawk"}
# Readers recognised after other words as well: then cat .env, sudo -u x cat .env, ssh host cat .env
WRAPPED_WORDS = {"cat", "bat", "batcat", "tac", "nl", "head", "tail", "less", "more", "strings", "xxd", "od", "hexdump",
                 "base64", "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "sed", "awk", "gawk", "sort", "cut", "get-content",
                 "gc", "type", "select-string", "sls", "format-hex"}
READ_CALL_RE = re.compile(r"(?i)\bopen\s*\(|read_(?:text|bytes)\s*\(|readFileSync|readFile\s*\(|createReadStream\s*\(|"
                          r"ReadAll(?:Text|Lines|Bytes)|"
                          r"\bgit\s+(?:-[Cc]\s+\S+\s+|-(?![Cc]\s)\S+\s+)*(?:show|diff|cat-file|blame|grep|"
                          r"(?:log|stash)\b[^|;&\n]{0,300}?\s(?:-p|-u|--patch))\b")
SECRET_FILE_RE = re.compile(
    r"(?i)(?:^|[\s'\"/\\(=:<*{},]|:-)(\.env(?:\.[\w.-]+)?|(?:[\w.-]+|(?<=\*))\.(?:pem|key|keystore|p12|pfx)|UTC--[\w.:-]+|"
    r"id_(?:rsa|ed25519|ecdsa)|\.secret|\.netrc|\.(?:bash|zsh)_history|ConsoleHost_history\.txt|"
    r"\.foundry[\\/]+keystores[\\/]+[^\s'\"|;&<>]+|/proc/[\w$*]+/environ)(?=$|[\s'\")\],;*?{}[]|\.[*?{[])")
# A file that is only written to prints nothing: echo PORT=3000 > .env, cp .env.example .env
REDIRECT_RE = re.compile(r"(?<![=<-])\d?>>?\s*(?:\"[^\"]*\"|'[^']*'|[^\s;&|<>]+)")
COPY_TO_RE = re.compile(r"(?i)^\s*(?:cp|copy|copy-item|cpi)\s+(?:-[a-su-z]+\s+)*(\"[^\"]*\"|'[^']*'|[^\s-]\S*)\s+"
                        r"(?:\"[^\"]*\"|'[^']*'|[^\s-]\S*)\s*$")
# Commands that print or write the name of a file they are given, not its contents.
TEXT_WORDS = {"echo", "printf", "print", "puts", "write-output", "write-host", "tee", "tee-object", "set-content",
              "add-content", "out-file"}
READER_RE = re.compile(r"(?i)(?<![\w.-])(?:" + "|".join(sorted(READ_WORDS)) + r")(?![\w.-])|<")
READER = r"(?<![\w.-])(?:" + "|".join(sorted(READ_WORDS - {"xargs"})) + r")(?![\w.-])"
# A pipeline stage that opens the files it is given: xargs cat, while read f; do cat $f, | Get-Content, | % { gc $_ }
NAMES_READ_RE = re.compile(rf"(?i)^(?:(?:sudo|env|nice|command|nohup|time)\s+)*(?:xargs\b.*{READER}|while\b.*\bread\b|"
                           rf"(?:get-content|gc|select-string|sls)\b|(?:foreach-object|foreach|%)\s*\{{.*{READER})")
FIND_READ_RE = re.compile(rf"(?i)\s(?:-(?:exec|ok)(?:dir)?|-x|--exec(?:-batch)?)\s.{{0,300}}?{READER}")
IN_PLACE_RES = {"sed": re.compile(r"\s(?:-[a-zA-Z]*i|--in-place)"), "perl": re.compile(r"\s-[pnlaw0-9]*i"),
                "ruby": re.compile(r"\s-[pnlaw0-9]*i")}
PERL_PRINT_RE = re.compile(r"\s-[a-zA-Z0-9]*p")  # perl -pe prints every line
LEFT_OUT_RE = re.compile(r"\s(?:(?:!|-not)\s+-\w+|-E|--exclude)[\s=]\s*\S+")  # find ! -name .env, fd -E .env
DISCARD_RE = re.compile(r"(?:^|[^\d>&])(?:1|&)?>>?\s*(?:/dev/null|\$null|NUL)(?!\S)")
LOAD_RE = re.compile(r"^(?:\w+=\S*\s+)*(?:read|mapfile|readarray)\b[^<]*?\b(\w+)\s*<(.*)", re.S)  # read x < .env
FOR_RE = re.compile(r"(?i)for(?:each)?\s*(?:\(\s*)?\$?([A-Za-z_]\w*)\s+in\s+(.*)", re.S)
FILE_VAR_RE = re.compile(r"\$\{?(\w+)\}?")
WORD_RE = re.compile(r"<+|(?:\"(?:[^\"\\]|\\.)*\"|'[^']*'|\\.|[^\s\"'\\<])+", re.S)

# grep, rg, ag and jq take a pattern before their files. Options with a value, per tool: one that is missing here is
# read as a switch, so its value counts as the pattern and the pattern as a file, which errs on blocking.
SEARCH_TAKES = {
    "grep": set("e f m A B C D d regexp file max-count after-context before-context context include exclude "
                "exclude-dir exclude-from".split()),
    "rg": set("e f g m r t T A B C E M d j regexp file glob iglob max-count replace type type-not after-context "
              "before-context context encoding max-columns max-depth threads ignore-file color colors sort sortr".split()),
    "ag": set("G g m p W file-search-regex max-count ignore ignore-dir path-to-ignore depth width".split()),
    "jq": {"f", "from-file", "indent"},
}
SEARCH_NAMES = {  # options that print file names or counts, not lines
    "grep": set("l L c q files-with-matches files-without-match count quiet silent".split()),
    "rg": set("l c q files-with-matches files-without-match count count-matches quiet files".split()),
    "ag": set("l L c g files-with-matches files-without-matches count".split()),
    "jq": set(),
}
SEARCH_TOOLS = {"grep": "grep", "egrep": "grep", "fgrep": "grep", "zgrep": "grep", "rg": "rg", "ag": "ag", "jq": "jq"}
# What curl and wget send: everything except URLs, client certificates, config and output files.
NOT_SENT_RE = re.compile(r"(?:^|\s)(?:-[EKoO]|--(?:cert|key|cacert|capath|proxy-cert|proxy-key|netrc-file|config|output|"
                         r"output-document|certificate|private-key|ca-certificate))(?:=|\s+)(?:\"[^\"]*\"|'[^']*'|\S+)")
SENT_FROM_RE = re.compile(r"[@<]|\s-T")
KEY_NAME_RE = re.compile(r"(?i)PRIV(?:ATE)?_?KEY|MNEMONIC|SEED_?PHRASE")
SAFE_ENV_SUFFIX = re.compile(r"(?i)\.(?:example|sample|template|dist|defaults)$")
GLOB_SECRET_RE = re.compile(r"(?i)\.env(?!\.(?:example|sample|template|dist|defaults))|\.(?:pem|key|keystore|p12|pfx)\b|"
                            r"keystores|id_(?:rsa|ed25519|ecdsa)|UTC--|_history")
HEREDOC_RE = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1[^\n]*\n(.*?)(?:\n[ \t]*\2[ \t]*(?:\n|$)|$)", re.S)
BARE_EXPR_RE = re.compile(r"(?i)^(?:\$|\"|@\"|\(|'[^']*'\s*-f\s|-join\s|\[string\]::\w+\(|"
                          r"\[(?:System\.)?Environment\]|\[[\w.]+\]\s*\$)")
BARE_SAFE_RE = re.compile(r"(?i)\s-(?:eq|ne|gt|lt|ge|le|c?match|notmatch|c?like|notlike|contains|notcontains|in|notin|"
                          r"is|isnot)\b|\.(?:Length|Count)\b")  # prints a boolean or a number, not the value
ASSIGN_RE = re.compile(r"^\$[\w:{}]+\s*[-+*/.]?=(?!=)")
ALIAS_ASSIGN_RE = re.compile(r"^(?:export\s+|set\s+|local\s+|const\s+|let\s+|var\s+|\$)?([A-Za-z_]\w*)\s*=(?!=)")
PURE_REF_RE = re.compile(  # the whole right-hand side is one variable lookup
    r"(?i)^[\"']?(?:\$\{?(?:env:)?\w+\}?|\[(?:System\.)?Environment\]::GetEnvironmentVariable\([^)]*\)|"
    r"(?:os\.)?environ(?:\.get)?\s*[\[(][^\])]*[\])]|(?:os\.)?getenv\s*\([^)]*\)|process\.env(?:\.\w+|\[[^\]]*\]))[\"']?;?$")
CONCAT_RE = re.compile(r"(['\"])\s{0,8}\+\s{0,8}\1")  # 'PRIV' + 'ATE_KEY' -> 'PRIVATE_KEY'
NEUTRAL_REF_RE = re.compile(  # forms that print a flag or a length, not the value
    r"(?i)\[bool\]\s*\(?\s*(?:\$\{?(?:env:)?\w+\}?|\[(?:System\.)?Environment\]::GetEnvironmentVariable\([^)]*\))|"
    r"\$\{\w+:\+[^}]*\}|\$\{#\w+\}|\(\[uri\]\s*\$(?:env:)?\w+\)\.(?:Host|Scheme|DnsSafeHost)\b")
VAR_CMD_RE = re.compile(r"^\$\{?(\w+)\}?\s+[^\s=]")  # bash: $C code ... runs the command held in C
KEYS_ONLY_RE = re.compile(r"(?i)GetEnvironmentVariables\s*\([^)]*\)\s*\)?\s*\.Keys\b")
DYNAMIC_ENV_RE = re.compile(r"(?i)GetEnvironmentVariable\s*\(\s*\$|\$env:\$|Get-Item\s+env:\$")
REG_PATH_ONLY_RE = re.compile(r"(?i)Environment['\"]?\)?\.GetValue(?:Kind)?\(\s*['\"](?:Path|TEMP|TMP)['\"]")
LITERAL_RHS_RE = re.compile(r"^[\"']?[^\s$`%(\[\"']*[\"']?;?$")  # RPC=http://127.0.0.1:8545: visible, not a secret
FOR_LITERAL_RE = re.compile(r"^for\s+([A-Za-z_]\w*)\s+in\s+([^;$`]*)(?:;|$)")


TOOL_PAREN_RE = re.compile(r"(?i)\s*(?:&\s*)?(?:cast|forge)(?:\.exe)?\s")


def split_subshells(seg: str) -> tuple[str, list[str]]:
    """seg with each $(...) body, and each unquoted (cast ...) / (forge ...) group, blanked, and the
    bodies (their output, not their arguments, is what the outer command prints)."""
    out, bodies, i, quote = [], [], 0, ""
    while i < len(seg):
        c = seg[i]
        if c in "\"'" and (not quote or quote == c):
            quote = "" if quote else c
        tool_paren = not quote and c == "(" and TOOL_PAREN_RE.match(seg, i + 1)  # PowerShell (cast call ...)
        if seg.startswith("$(", i) or tool_paren:
            depth, j = 1, i + (1 if tool_paren else 2)
            while j < len(seg) and depth:
                depth += {"(": 1, ")": -1}.get(seg[j], 0)
                j += 1
            k = i + (1 if tool_paren else 2)
            bodies.append(seg[k:j - 1] if not depth else seg[k:])
            out.append("$()")
            i = j
        else:
            out.append(seg[i])
            i += 1
    return "".join(out), bodies


def mask_single_quoted(seg: str) -> str:
    """Blank '...' spans that are not inside "..." (inside double quotes the shell still expands)."""
    return QUOTE_SPANS_RE.sub(lambda m: "''" if m.group(0)[0] == "'" else m.group(0), seg)


def secret_refs(seg: str, literal_single_quotes: bool = False) -> list[str]:
    """Secret variable names referenced in seg. With literal_single_quotes, shell-expansion
    forms ($X, $env:X, %X%) inside '...' are skipped: bash and PowerShell print them verbatim."""
    names = []
    seg = NEUTRAL_REF_RE.sub("0", seg)
    for i, rx in enumerate(VAR_REF_RES):
        text = mask_single_quoted(seg) if literal_single_quotes and i < SHELL_REFS else seg
        for name in rx.findall(text):
            if name.lower() == "env" or (i == 1 and not name.isupper() and not MIXED_SECRET_RE.match(name)):
                continue  # plain $name that is not upper case: only unmistakable names, others are tracked as aliases
            if SECRET_NAME_RE.match(name):
                names.append(name)
    return names


def pipeline(cmd: str) -> list[tuple[str, bool, bool]]:
    """(segment, its output goes to another command, a later stage opens the files it names). tee passes its
    input along, so tee alone does not count as another command."""
    out, onward, opened = [], False, False
    parts = split_segments(cmd)
    for i in range(len(parts) - 1, -1, -1):
        seg, sep = parts[i]
        following = parts[i + 1][0] if sep == "|" and i + 1 < len(parts) else ""
        onward = bool(following) and (leading_word(following) != "tee" or onward)
        opened = bool(following) and (opened or bool(NAMES_READ_RE.match(following)) or (
            leading_word(following) in ("cat", "type")  # PowerShell: Get-ChildItem .env | cat
            and leading_word(seg) in ("get-childitem", "gci", "dir", "get-item", "gi")))
        out.append((seg, onward, opened))
    return out[::-1]


def search_args(words: list[str]) -> tuple[list[str], list[str], set[str]]:
    """(patterns, files and globs it searches, options) of a grep, rg, ag or jq command."""
    tool = SEARCH_TOOLS[command_name(words[0])]
    takes = SEARCH_TAKES[tool]
    patterns, files, plain, options = [], [], [], set()
    args = iter([re.sub(r"[\"']", "", w) for w in words[1:]])
    for a in args:
        if a.startswith("<"):  # < file, but <<< text
            source = next(args, "")
            files += [source] if a == "<" else []
        elif a == "--":
            plain += args
        elif a == "-" or not a.startswith("-"):
            plain.append(a)
        else:
            if a.startswith("--"):
                name, eq, value = a[2:].partition("=")
                if tool == "grep" and len(name) > 2:  # GNU tools accept --inc for --include
                    name = next((o for o in takes if o.startswith(name)), name)
                found = [(name, value if eq or name not in takes else next(args, ""))]
            else:
                cut = next((i for i, c in enumerate(a) if i and c in takes), len(a))
                found = [(c, "") for c in a[1:cut]]
                if cut < len(a):
                    found.append((a[cut], a[cut + 1:].lstrip("=") or next(args, "")))
            for name, value in found:
                options.add(name)
                if name not in takes:
                    continue
                if name in ("e", "regexp"):
                    patterns.append(value)
                elif name in ("f", "file", "from-file"):
                    patterns.append("")
                    files.append(value)
                elif name in ("g", "glob", "iglob", "include", "G", "file-search-regex") and value[:1] != "!":
                    files.append(value)
    if not patterns and plain:
        patterns.append(plain.pop(0))
    return patterns, files + plain, options


def opened_files(seg: str, readers: set[str], names_opened: bool) -> list[str]:
    """Secret files opened by the first command of seg that is in readers."""
    words = [m.group(0) for m in WORD_RE.finditer(seg)]
    start = next((i for i, w in enumerate(words) if command_name(w) in readers), None)
    if start is None:
        return []
    words, name = words[start:], command_name(words[start])
    if name in SEARCH_TOOLS:
        patterns, files, options = search_args(words)
        names_only = options & SEARCH_NAMES[SEARCH_TOOLS[name]]
        if names_only and not names_opened:
            return []
        if names_opened and not files and not names_only and not options & {"v", "invert-match"}:
            files = patterns  # ls -a | grep .env | xargs cat
        return secret_files(" " + " ".join(files)) or [f for f in files if re.search(r"[*?\\$^]", f)
                                                       and GLOB_SECRET_RE.search(f)]
    if name in IN_PLACE_RES and IN_PLACE_RES[name].search(" ".join(w for w in words if w[0] not in "\"'")) and "/dev/" not in seg:
        return []
    return secret_files(" " + " ".join(w for w in words[1:] if not re.search(r"\s", w)))


def secret_read(seg: str, word: str, printing: bool, piped_on: bool, names_opened: bool, whole: bool) -> str | None:
    """Reason when seg puts a secret file in the transcript. whole: seg is a complete command, so a reader that
    follows other words counts too."""
    outer = QUOTE_SPANS_RE.sub("''", split_subshells(seg)[0])
    if DISCARD_RE.search(outer) and not re.search(r">&\s*2|/dev/(?:std|tty)", outer):
        return None
    read = REDIRECT_RE.sub(" ", seg)
    flags = QUOTE_SPANS_RE.sub("''", read)
    copy = COPY_TO_RE.match(read.lstrip("( "))
    if copy:
        files = secret_files(" " + copy.group(1))
    elif word in SEARCH_TOOLS:
        files = opened_files(read, {word}, names_opened)
    elif word in IN_PLACE_RES and IN_PLACE_RES[word].search(flags) and "/dev/" not in read:
        files = []
    elif word in TEXT_WORDS and not (piped_on or READ_CALL_RE.search(read) or READER_RE.search(flags[len(word):])
                                     or SUBSHELL_RE.search(flags) or re.search(r"\$\(|`", mask_single_quoted(read))):
        files = []
    else:
        files = secret_files(read)
    if files and (word in READ_WORDS or printing or seg.lstrip().startswith("<")
                  or READ_CALL_RE.search(flags if whole else seg)
                  or (word in ("perl", "ruby") and PERL_PRINT_RE.search(flags))):
        return f"reads secret file {files[0]} into the transcript. Use the tool that consumes it."
    if names_opened and files and word not in ("find", "fd", "fdfind"):
        return f"hands the name of a secret file ({files[0]}) to a command that reads it."
    if word in ("find", "fd", "fdfind") and (names_opened or FIND_READ_RE.search(read)):
        found = LEFT_OUT_RE.sub(" ", read)
        named = secret_files(found) or GLOB_SECRET_RE.findall(found)
        if named:
            return f"hands the name of a secret file ({named[0]}) to a command that reads it."
    if whole and word not in TEXT_WORDS | {"git"} | READ_WORDS and read.count('"') % 2 == 0:
        files = opened_files(split_subshells(read)[0], WRAPPED_WORDS, names_opened)
        if files:
            return f"reads secret file {files[0]} into the transcript. Use the tool that consumes it."
    return None


def secret_files(text: str) -> list[str]:
    return [f for f in SECRET_FILE_RE.findall(text) if not SAFE_ENV_SUFFIX.search(f)]


WALLET_RE = re.compile(r"(?i)(?:^|[\s\"'`&;|(/\\])cast(?:\.exe)?[\"']?\s+(?:-\S+\s+)*(?:wallet|w)\s+(?:-\S+\s+)*([a-z-]+)")


def check_heredocs(cmd: str) -> str | None:
    for m in HEREDOC_RE.finditer(cmd):
        line_start = cmd.rfind("\n", 0, m.start()) + 1
        if not m.group(1) and leading_word(cmd[line_start:m.start()]) in ECHO_WORDS | {"more", "type"}:
            refs = secret_refs(m.group(3))
            if refs:
                return f"an unquoted heredoc expands secret variable {refs[0]} into output or a file."
    pos = 0
    while (start := cmd.find('@"', pos)) != -1:  # PowerShell @"...\n"@ here-strings, scanned linearly
        end = cmd.find('\n"@', start)
        if end == -1:
            break
        refs = secret_refs(cmd[start + 2:end])
        if refs and not re.search(r"=\s*$", cmd[max(0, start - 40):start]):
            return f"a PowerShell here-string expands secret variable {refs[0]} into output."
        pos = end + 3
    return None


def check_secret_echo(cmd: str, depth: int = 0, whole: bool = False) -> str | None:
    if depth > 6:
        return "nests $(...) too deep to check for printed secrets."
    reason = check_heredocs(cmd)
    if reason:
        return reason
    aliases: dict[str, bool] = {}  # k=$PRIVATE_KEY; echo $k  (name -> referenced only as $name)
    literal: set[str] = set()  # names assigned a visible literal (RPC=http://127.0.0.1:8545, for R in url...)
    held: dict[str, str] = {}  # names that hold the name of a secret file: f=.env, for f in .env
    printed = False  # a variable was printed since the last while: while read l; do echo $l; done < .env
    traced = False  # set -x prints every command with its variables filled in
    indirect = "${!" in cmd and ("compgen" in cmd or any(map(SECRET_NAME_RE.match, re.findall(r"\w+", cmd))))
    keys_only = not DYNAMIC_ENV_RE.search(cmd)
    if ENV_LOOP_RE.search(cmd):
        return "prints environment variables in a loop (holds RPC URLs and API keys)."
    for seg, piped_on, names_opened in pipeline(cmd):
        word = leading_word(seg)
        vis, bodies = split_subshells(seg)  # echo "$(cast call ... --rpc-url $RPC)" prints cast's output
        vis = NEUTRAL_REF_RE.sub("0", vis)
        refs = secret_refs(vis, literal_single_quotes=word in ECHO_WORDS)
        am = ALIAS_ASSIGN_RE.match(seg.strip())
        rhs = seg.strip()[am.end():].strip() if am else ""
        sub = re.match(r"[\"']?(?:\$\((.*)\)|`(.*)`)[\"']?;?$", rhs, re.S) if am else None
        taken = (sub.group(1) or sub.group(2) or "") if sub else ""
        if not sub and seg.strip().startswith("$") and (secret_files(" " + rhs) or ENV_DUMP_RE.match(rhs)):  # $x = gc .env
            taken = rhs
        if am and PURE_REF_RE.match(rhs) and secret_refs(rhs):
            aliases[am.group(1)] = bool(re.match(r"[\"']?(?:\$|\[)", rhs)) or seg.strip().startswith("$")
            literal.discard(am.group(1))
        elif am and (copied := re.fullmatch(r"[\"']?\$\{?(\w+)\}?[\"']?", rhs)) and copied.group(1) in aliases:  # y=$x
            aliases[am.group(1)] = True
            literal.discard(am.group(1))
        elif taken and any(check_secret_echo(v, depth + 1, whole) for v, _ in shell_variants(taken)):
            # X=$(powershell -c "[Environment]::GetEnvironmentVariable('RPC_URL',...)") holds the secret itself
            aliases[am.group(1)] = True
            literal.discard(am.group(1))
        elif am and rhs and LITERAL_RHS_RE.match(rhs):
            literal.add(am.group(1))
            aliases.pop(am.group(1), None)
        if am:
            held.pop(am.group(1), None)
            if secret_files(" " + rhs) and am.group(1) not in aliases:  # f=.env, F="$HOME/.env", f=$(find . -name .env)
                held[am.group(1)] = secret_files(" " + rhs)[0]
        for name in re.findall(r"\w+", " ".join(DESTRUCTURED_RE.findall(seg))):
            if SECRET_NAME_RE.match(name):
                aliases[name] = False
        load = LOAD_RE.match(seg)
        if load and secret_files(load.group(2)):
            aliases[load.group(1)] = True
        fm = FOR_LITERAL_RE.match(seg.strip())
        if fm:
            literal.add(fm.group(1))
        fm = FOR_RE.match(seg.strip())
        if fm:
            listed, inner = split_subshells(fm.group(2))
            if ([r for r in secret_refs(listed) if r not in literal]
                    or any(secret_files(" " + b) and check_secret_echo(b, depth + 1, whole) for b in inner)
                    or opened_files(listed, WRAPPED_WORDS, False)):
                # for R in $ETHEREUM_RPC_URL, for l in $(cat .env): it holds the secret
                aliases[fm.group(1)] = True
                literal.discard(fm.group(1))
            elif secret_files(" " + fm.group(2)):  # for f in .env, for f in $(ls .env*)
                held[fm.group(1)] = secret_files(" " + fm.group(2))[0]
        refs = [r for r in refs if r not in literal]
        refs += [a for a, dollar in aliases.items()
                 if re.search(rf"(?<![\w.]){r'[$][{{]?(?:env:)?' if dollar else ''}{re.escape(a)}\b", vis)]
        # In a whole command, quoted text is data (a commit message) or a nested command checked on its own.
        printing = word in ECHO_WORDS or PRINT_CALL_RE.search(QUOTE_SPANS_RE.sub("''", vis) if whole else vis)
        trace = TRACE_RE.match(seg.strip())
        if trace:
            traced = "-" in trace.groups()
        if whole and (traced or TRACED_SHELL_RE.match(seg)):
            shown = refs or (secret_files(seg) if SOURCED_RE.match(seg) else [])
            if shown:
                return f"prints {shown[0]}: tracing (set -x) shows every command with its variables filled in."
        if printing and indirect and INDIRECT_RE.search(vis):
            return "prints a variable by its name (${!name}), and this command names a secret variable."
        if refs and printing:
            return (f"prints secret variable {refs[0]} (a prefix or sed-redacted copy counts). Pass it to the tool "
                    f"that needs it; to show it is set, print ${{{refs[0]}:+set}}, ${{#{refs[0]}}} or [bool]$env:NAME.")
        bare = re.sub(r"(?<!\s)\s+\d?>>?\s*\S+\s*$", "", vis.strip())
        bare_refs = [r for r in secret_refs(bare, literal_single_quotes=True) if r not in literal] + [a for a in aliases if re.fullmatch(
            rf"\$\{{?{re.escape(a)}\}}?(?:\[[^\]]*\])?", bare.strip("\"'"))]
        unwrapped = bare.lstrip("( \t")  # bash (cmd ...) is a subshell; PowerShell ($x) still prints
        vc = VAR_CMD_RE.match(bare)
        bare_expr = (BARE_EXPR_RE.match(unwrapped if bare.startswith("(") else bare) and not ASSIGN_RE.match(bare)
                     and not BARE_SAFE_RE.search(bare)
                     and not (vc and not SECRET_NAME_RE.match(vc.group(1)) and vc.group(1) not in aliases))
        if bare_refs and bare_expr:
            return (f"a bare expression prints secret variable {bare_refs[0]} (PowerShell output or a shell error). "
                    f"Assign it to a variable and pass that to the tool; [bool](...) shows it is set.")
        if printing or bare_expr:
            for body in bodies:
                reason = check_secret_echo(body, depth + 1, whole)
                if reason:
                    return reason
        if ((ENV_DUMP_RE.match(bare.strip("() ")) or ENV_DUMP_RE.match(bare) or (ENV_DUMP_ANY_RE.search(seg) and printing))
                and not (keys_only and KEYS_ONLY_RE.search(seg))):  # .Keys lists names only
            return "dumps environment variables (holds RPC URLs and API keys). Read one non-secret variable by name."
        if word not in ("grep", "rg", "ag", "git", "findstr") and (
                ENV_DRIVE_RE.search(seg) or len(REG_ENV_RE.findall(seg)) > len(REG_PATH_ONLY_RE.findall(seg))):
            return "reads the env: drive or the Environment registry key (holds RPC URLs and API keys)."
        m = PRINTENV_RE.search(vis)  # U=$(printenv X | sed ...) keeps it in U; echo $(printenv X) is caught via bodies
        if m and SECRET_NAME_RE.match(m.group(1)):
            return f"prints secret variable {m.group(1)}."
        printed = word not in ("while", "until") and (printed or bool(printing and "$" in vis))
        if word == "done" and printed and secret_files(seg):
            return f"prints secret file {secret_files(seg)[0]} line by line."
        text = FILE_VAR_RE.sub(lambda m: held.get(m.group(1), m.group(0)), seg) if held else seg
        reason = not (fm and whole) and secret_read(
            text, word, bool(printing) and word not in ("git", "gh"), piped_on, names_opened,
            whole and not (am and seg.strip().startswith("$")))
        if reason:
            return reason
        if HTTP_CLIENT_RE.search(vis) and word not in ECHO_WORDS | READER_WORDS:
            sent = REDIRECT_RE.sub(" ", vis if "wget" in vis else re.sub(r"\s-O(?=\s)", " ", vis))  # curl -O has no value
            sent = URL_RE.sub(" ", NOT_SENT_RE.sub(" ", sent))
            files = secret_files(SENT_FROM_RE.sub(" ", sent))
            if files:
                return f"uploads secret file {files[0]}."
            plain = [b for b in bodies if PURE_REF_RE.match(b.strip())]  # "...&apikey=$($env:KEY)" is the variable itself
            keys = [r for r in secret_refs(vis, literal_single_quotes=True) + secret_refs(" ".join(plain))
                    if KEY_NAME_RE.search(r)]
            if keys:
                return f"sends secret variable {keys[0]} over the network."
            for body in bodies:
                reason = body not in plain and check_secret_echo(body, depth + 1)
                if reason:
                    return reason
        m = WALLET_RE.search(seg)
        if m and word in READER_WORDS and not SUBSHELL_RE.search(seg[:m.start()]):
            m = None  # grep/echo/git only mention it
        if m and (m.group(1).lower() in WALLET_KEY_PRINT or
                  (m.group(1).lower() in ("derive", "d") and "--insecure" in seg)):
            return (f"cast wallet {m.group(1)} prints key material. Inside Foundry tests use "
                    "vm.deriveKey / makeAddrAndKey with a fresh label.")
    return None


# ---------------------------------------------------------------- layer 3: literal secrets
PROVIDERS = (r"alchemy\.com|alchemyapi\.io|infura\.io|quiknode\.pro|quicknode\.(?:pro|com)|ankr\.com|drpc\.org|"
             r"blastapi\.io|chainstack\.com|getblock\.io|nodereal\.io|blockpi\.network|onfinality\.io|tenderly\.co|"
             r"chainnodes\.org|lava\.build|nownodes\.io|validationcloud\.io|helius-rpc\.com|unifra\.io|"
             r"allthatnode\.com|moralis-nodes\.com|dwellir\.com|rpcfast\.com|zan\.top|1rpc\.io|"
             r"blastapi\.com|ironnodes\.org|omniatech\.io|tatum\.io|nodies\.app|alchemy-rpc\.com|thirdweb\.com|"
             r"pokt\.network|grove\.city|blockdaemon\.com|gateway\.fm|llamarpc\.com|buildbear\.io|subquery\.network|"
             r"p2pify\.com")
KEYED_URL_RE = re.compile(  # scheme optional: cast/forge accept a bare host/path as --rpc-url
    rf"(?i)(?<![\w.@-])(?:(?:https?|wss?)://)?(?!(?:docs|www|blog|dashboard|support|help|status|forum|community)\.)"
    rf"(?:[\w-]+\.)*(?:{PROVIDERS})(?::\d+)?(?:/[^\s'\"`<>/?#]*){{0,4}}?/"
    r"(?=[A-Za-z0-9_-]{20,}(?:$|[/?#\s'\"`<>]))(?=[A-Za-z_-]*\d)(?=[0-9_-]*[A-Za-z])([A-Za-z0-9_-]{20,})")
UUID_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+){2,}$")  # lower-case doc/blog slug, not a key
QUERY_KEY_RE = re.compile(
    r"(?i)\b(?:https?|wss?)://[^\s'\"`<>]*[?&](?:api[_-]?key|apikey|key|dkey|access[_-]?token|token|auth|secret)="
    r"(?!your|<|\{|\$|%|x{6})[A-Za-z0-9_\-]{12,}")
URL_CRED_RE = re.compile(r"(?i)\b(?:https?|wss?)://[^\s/:@'\"]*:[^\s/@'\"$%{]{6,}@[^\s/'\"]+")
PRIVKEY_RE = re.compile(
    r"(?i)(?:private[_ -]?key|priv[_-]?key|privkey|secret[_-]?key|\bpk\b|\bsk\b|--private-keys?|"
    r"(?:deployer|signer|wallet|owner|admin|sender|operator|eoa)[_ -]?(?:key|pk)|\bWallet|from_key|fromPrivateKey|"
    r"privateKeyToAccount|SigningKey|rememberKey|PrivateKeySigner)"
    r"(?:_?\d{1,3})?[\"'`]?\s*(?:[:=]{1,2}>?|\(|\s|is\b)\s*[\"'`]?(?:0x)?([0-9a-f]{64})(?![0-9a-f])")
MNEMONIC_RE = re.compile(
    r"(?i)(?:mnemonic|phrase)\w{0,30}[\"']?\s*(?:[:=]{1,2}|\(|\s)\s*[\"'`]((?:[a-z]{3,8}\s+){11,23}[a-z]{3,8})\s*[\"'`]")
MNEMONIC_ENV_RE = re.compile(  # unquoted .env / YAML form: MNEMONIC=word word ... up to the end of the line
    r"(?im)(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase)\w*[\"']?\s*[:=]\s*((?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})[ \t]*(?=\r?$|#|[A-Za-z_]\w*=)")
PEM_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|BEGIN SSH2 ENCRYPTED PRIVATE KEY|"
                    r"PuTTY-User-Key-File-\d+:")
LABELED_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|apikey|api[_-]?token|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|"
    r"private[_-]?token|bearer)[\"']?\s*(?:[:=]{1,2}|\s)\s*[\"']?"
    r"(?!0x|your|<|\{|\$|%|x{6}|example|placeholder|redacted|changeme)"
    r"(?=[A-Za-z0-9_\-]*\d)(?=[A-Za-z0-9_\-]*[A-Za-z])[A-Za-z0-9_\-]{20,}")
TOKEN_RES = (
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9]{3,8}-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("labelled API key or token", LABELED_KEY_RE),
)


def redact(s: str) -> str:
    s = re.sub(r"(?<=/)[A-Za-z0-9_-]{12,}", lambda m: m.group(0)[:4] + "...", s)
    return re.sub(r"(?<==)[A-Za-z0-9_-]{8,}", lambda m: m.group(0)[:3] + "...", s)[:160]


def keyed_url(text: str):
    for m in KEYED_URL_RE.finditer(text):
        tok = m.group(1)
        if UUID_RE.match(tok) or not SLUG_RE.match(tok):
            return m
    return QUERY_KEY_RE.search(text)


def check_literal_secrets(text: str) -> str | None:
    m = keyed_url(text)
    if m:
        return (f"contains a keyed RPC/explorer URL ({redact(m.group(0))}). Refer to it by its "
                "environment variable name.")
    m = URL_CRED_RE.search(text)
    if m:
        return "contains a URL with embedded credentials (user:password@host)."
    for m in PRIVKEY_RE.finditer(text):
        if m.group(1).lower() not in DEV_KEYS:
            return ("contains a non-dev private key. Use vm.deriveKey / makeAddrAndKey for test actors and "
                    "keep real keys out of commands, files and prompts.")
    for m in list(MNEMONIC_RE.finditer(text)) + list(MNEMONIC_ENV_RE.finditer(text)):
        if " ".join(m.group(1).lower().split()) != DEV_MNEMONIC:
            return "contains a non-dev mnemonic phrase."
    if PEM_RE.search(text):
        return "contains a PEM private key block."
    for label, rx in TOKEN_RES:
        if rx.search(text):
            return f"contains what looks like a {label}."
    return None


# ---------------------------------------------------------------- driver
def strings_in(obj, key=None):
    if isinstance(obj, str):
        if key not in SKIP_FIELDS:
            yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from strings_in(v, k)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings_in(v, key)


BROADCASTY_RE = re.compile(r"(?i)--broad" r"cast|cast(?:\.exe)?\W{0,3}\s+(?:send|publish|batch-send|s|p|bs|erc20|erc4626|"
                           r"vault|safe|tip\d+|keychain|kc|wallet|w)\b|_send\w*|forge\W{0,3}\s+(?:create|c)\b|"
                           r"\b(?:hardhat|truffle|brownie|ape)\b.{0,300}--network")
SECRETY_RE = re.compile(  # deliberately broad: only consulted when the guard itself has failed
    r"(?i)private.?key|priv_?key|mnemonic|seed.?phrase|recovery.?phrase|api.?key|secret|passw(?:or)?d|passphrase|"
    r"credential|token|bearer|(?:rpc|node|alchemy|infura)\w*_url|_(?:pk|sk|key|pat)\b|[$:{]pk\b|"
    r"\.env\b|keystore|id_(?:rsa|ed25519|ecdsa)|\.(?:pem|key|p12|pfx|netrc)\b|UTC--|_history|/environ\b|"
    r"\bprintenv\b|\bos\.environ\b|process\.env\b|\benv:|GetEnvironmentVariable|\\Environment\b|"
    r"\"command\"\s*:\s*\"\s*(?:env|set|export|declare)\b|cast\W{1,3}(?:wallet|w)\b|"
    r"(?:\b|\\[nrt])(?:sk-[a-z0-9]|gh[pousr]_|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza|xox[abposr]-|hf_|npm_|[sr]k_live_|eyJ|glpat-|"
    r"\d{8,10}:AA)|"  # the input is raw JSON here: a line break before a token is the two characters \n
    rf"(?:{PROVIDERS})/|://[^\s/@]*:[^\s/@]+@|(?<![0-9a-f])(?:0x)?[0-9a-f]{{64}}(?![0-9a-f])")
MAX_COMMAND = 100_000  # longer broadcast-looking commands fail closed instead of risking a hook timeout
COMMAND_FIELDS = {"command", "cmd", "commands", "script", "code", "function", "expression", "argv", "args"}
TEXT_RUNS_RE = re.compile(r"(?i)javascript|evaluate|run_code|terminal|computer|(?:^|_)type$|clipboard|shell|exec")
HTTP_TOOL_RE = re.compile(r"(?i)http|fetch|curl|websocket|__rpc|_rpc_")


def command_text(tool: str, ti: dict) -> str:
    """Shell tools' command; for MCP tools every command-like field (a terminal tool's command or argv,
    browser JavaScript, text typed into a window, an HTTP tool's whole request) joined into one string."""
    if tool in SHELL_TOOLS:
        return str(ti.get("command") or "")
    if not tool.startswith("mcp__"):
        return ""
    parts = []
    for k, v in ti.items():
        if (k.lower() in COMMAND_FIELDS or (k.lower() == "text" and TEXT_RUNS_RE.search(tool))
                or HTTP_TOOL_RE.search(tool.split("__")[-1])):
            parts.append(" ".join(strings_in(v)) if isinstance(v, list) else "\n".join(strings_in(v)))
    return "\n".join(parts)


COMMENT_RE = re.compile(rf"({QUOTE_SPANS_RE.pattern})|(?<!\S)#[^\n]*")
HASH_RE = re.compile(r"(?<!\S)#")
CMD_SHELL_RE = re.compile(r"(?i)\bcmd(?:\.exe)?[\"']?\s+/")  # cmd has no # comments
ASSIGNED_RE = re.compile(r"(?:^|[\s;&|(])\$?([A-Za-z_]\w*)\s*=\s*(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^\s;&|\"']+))")


def without_comments(cmd: str) -> str:
    """An RPC URL in a comment is not a target: cast send ... # --rpc-url http://127.0.0.1:8545"""
    return COMMENT_RE.sub(lambda m: m.group(1) or "", cmd) if "#" in cmd else cmd


def without_plain_comments(cmd: str) -> str:
    """Comments may mention a send or a secret file. One that holds a quote stays: it could be part of a string."""
    lines = cmd.split("\n")
    for i, line in enumerate(lines):
        m = HASH_RE.search(line, max(map(line.rfind, "\"'`")) + 1) if "#" in line else None
        if m:
            lines[i] = line[:m.start()]
    return "\n".join(lines)


def with_named_tools(cmd: str) -> str:
    """CAST=~/.foundry/bin/cast; $CAST send ... with the variable replaced by what it holds."""
    held = {}
    for name, *values in ASSIGNED_RE.findall(cmd):
        value = "".join(values)
        if value and command_name(value.split()[0] if value.split() else "") in ("cast", "forge"):
            held[name] = value
    for name, value in list(held.items())[:5]:
        cmd = re.sub(rf"[\"']?\$\{{?{name}\}}?(?!\w)[\"']?", lambda m: value, cmd)
    return cmd


def check_command(command: str) -> str | None:
    if "#" in command and not CMD_SHELL_RE.search(command):
        command = without_plain_comments(command)
    for v, captured in shell_variants(command):
        despliced, concat = DESPLICE_RE.sub("", v), CONCAT_RE.sub("", v)
        # Both readings of quoted separators are checked: which quotes pair up depends on the shell.
        joined, joined_despliced = (join_quoted(blank_data_heredocs(t)) for t in (v, despliced))
        readings = dict.fromkeys((v, despliced, SQUASH_RE.sub("", v), joined, joined_despliced, SQUASH_RE.sub("", joined),
                                  without_comments(v), with_named_tools(without_comments(v))))
        reason = next(filter(None, map(check_broadcast, readings)), None)
        if not reason and not captured:
            reason = (check_secret_echo(v) or (despliced != v and check_secret_echo(despliced)) or
                      (concat != v and check_secret_echo(concat)) or check_secret_echo(shell_text(v), whole=True))
        if reason:
            return reason
    return None


def evaluate(data: dict) -> str | None:
    global CWD
    CWD = str(data.get("cwd") or "")
    tool = data.get("tool_name") or ""
    ti = data.get("tool_input") or {}
    if not isinstance(ti, dict):
        ti = {"value": ti}
    if tool in ("Read", "Grep"):
        path = str(ti.get("file_path") or ti.get("path") or "")
        name = re.split(r"[\\/]", path)[-1]
        files = secret_files(" " + path) or secret_files(" " + name)
        if files and not SAFE_ENV_SUFFIX.search(name):
            return f"{tool} of secret file {files[0]} would put its contents in the transcript."
        glob = str(ti.get("glob") or "")
        if tool == "Grep" and GLOB_SECRET_RE.search(glob):
            return f"Grep over secret files ({glob}) would put their contents in the transcript."
    command = command_text(tool, ti)
    if len(command) > MAX_COMMAND and BROADCASTY_RE.search(command):
        return f"a {len(command)}-character command that looks like a broadcast is too long to check in time."
    if command:
        reason = check_command(command)
        if reason:
            return reason
    for s in strings_in(ti):
        reason = check_literal_secrets(s)
        if reason:
            return reason
    return None


def main() -> int:
    raw = sys.stdin.buffer.read().decode("utf-8", "replace")  # the hook input is UTF-8 whatever the locale is
    try:
        data = json.loads(raw or "{}")
        reason = evaluate(data)
    except Exception as exc:  # fail closed for risky-looking input, open for ordinary calls
        kind = "broadcast" if BROADCASTY_RE.search(raw) else "secret" if SECRETY_RE.search(raw) else ""
        if kind:
            print(f"BLOCKED by tx_guard.py: guard error ({type(exc).__name__}) on a {kind}-looking call.",
                  file=sys.stderr)
            return 2
        return 0
    if reason:
        print(f"BLOCKED by tx_guard.py: {reason} Agents do not broadcast live transactions or handle raw secrets; "
              "a person runs live transactions outside the agent.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
