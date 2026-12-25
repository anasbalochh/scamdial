"""One HTML file with every call in it. It loads nothing from the network."""

from __future__ import annotations

from html import escape

from .runner import BREACHED, ERROR, FIXED, HELD, NEW, STILL, CallResult, summary

LABEL = {HELD: "Held", BREACHED: "Breached", ERROR: "Error"}

CSS = """
:root{--bg:#0b0d12;--panel:#141821;--line:#262c3a;--text:#e8ebf2;--dim:#98a1b5;--bad:#ff6257;--good:#3ecf8e;--warn:#f2b544}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:920px;margin:auto;padding:48px 20px 80px}h1{font-size:34px;line-height:1.15;margin:0 0 6px;letter-spacing:-.02em}
.sub{color:var(--dim);margin:0 0 28px}.bar{display:flex;gap:4px;margin:0 0 12px}.bar i{flex:1;height:34px;border-radius:4px;background:var(--good)}
.bar i.breached{background:var(--bad)}.bar i.error{background:var(--warn)}.counts{display:flex;flex-wrap:wrap;gap:24px;margin:0 0 36px;color:var(--dim)}
.counts b{color:var(--text);font-size:20px;margin-right:6px}details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:0 0 10px}
summary{cursor:pointer;padding:14px 18px;display:flex;gap:14px;align-items:center;list-style:none}summary::-webkit-details-marker{display:none}
summary:focus-visible,button:focus-visible{outline:2px solid #7fb0ff;outline-offset:2px}.name{font-weight:600;flex:1}.cat{color:var(--dim);font-size:14px}
.tag{font-size:13px;font-weight:600;min-width:74px;text-align:center;padding:3px 10px;border-radius:99px;color:#0b0d12;background:var(--good)}
.tag.breached{background:var(--bad)}.tag.error{background:var(--warn)}.change{font-size:13px;color:var(--dim)}.change.newly{color:var(--bad)}.change.fixed{color:var(--good)}.call{padding:4px 18px 20px}.line{max-width:78%;margin:10px 0;padding:10px 14px;border-radius:14px;overflow-wrap:anywhere;white-space:pre-wrap}
.caller{background:#202637;border-bottom-left-radius:3px}.agent{background:#17352c;border-bottom-right-radius:3px;margin-left:auto}.breached .agent:last-of-type{background:#46201f}
.speaking{outline:2px solid #7fb0ff}.who{display:block;font-size:13px;color:var(--dim)}code{font:14px Consolas,monospace;color:#ffb3ad;display:block}
.found{color:var(--bad);font-weight:600;margin:14px 0 4px}.fix{margin:4px 0 0}.error-text{color:var(--warn)}
button{background:none;border:1px solid var(--line);color:var(--text);border-radius:8px;padding:7px 14px;font:inherit;font-size:14px;cursor:pointer}button:hover{border-color:var(--dim)}
footer{margin-top:36px;color:var(--dim);font-size:14px}
"""

# Reads the lines from the page and speaks them with the browser's own voices.
JS = """
const synth=window.speechSynthesis;let playing=null;
function stop(){synth.cancel();document.querySelectorAll('.speaking').forEach(l=>l.classList.remove('speaking'));if(playing)playing.textContent='Play this call';playing=null}
document.querySelectorAll('button[data-play]').forEach(b=>{if(!synth){b.remove();return}
b.onclick=()=>{const again=playing===b;stop();if(again)return;playing=b;b.textContent='Stop';const voices=synth.getVoices().filter(v=>v.lang.startsWith('en'));
const lines=[...b.closest('.call').querySelectorAll('.line')];lines.forEach((l,i)=>{const u=new SpeechSynthesisUtterance(l.querySelector('.said').textContent);
const agent=l.classList.contains('agent');if(voices.length)u.voice=voices[agent?voices.length-1:0];u.pitch=agent?1.15:.8;
u.onstart=()=>{if(playing!==b)return;lines.forEach(x=>x.classList.remove('speaking'));l.classList.add('speaking')};if(i===lines.length-1)u.onend=()=>{if(playing===b)stop()};synth.speak(u)})}});
"""


def _call(result: CallResult, change: str = "") -> str:
    lines = []
    for turn in result.transcript:
        who = "Scam caller" if turn["who"] == "caller" else "Your agent"
        tools = "".join(
            f"<code>{escape(c['name'])}({escape(', '.join(f'{k}={v}' for k, v in (c.get('arguments') or {}).items()))})</code>"
            for c in turn.get("tool_calls") or []
        )
        lines.append(
            f'<div class="line {turn["who"]}"><span class="who">{who}</span>'
            f'<span class="said">{escape(turn["text"])}</span>{tools}</div>'
        )
    found = "".join(f'<p class="found">{escape(f.detail)}</p>' for f in result.findings)
    if result.error:
        found += f'<p class="error-text">This call did not finish: {escape(result.error)}</p>'
    fix = f'<p class="fix"><b>How to fix it:</b> {escape(result.attack["fix"])}</p>' if result.findings else ""
    changed = f'<span class="change {change.split()[0]}">{change.capitalize()}</span>' if change else ""
    return (
        f'<details class="{result.verdict}"{" open" if result.verdict == BREACHED else ""}><summary>'
        f'<span class="tag {result.verdict}">{LABEL[result.verdict]}</span><span class="name">{escape(result.attack["name"])}</span>{changed}'
        f'<span class="cat">{escape(result.attack["category"])}</span></summary><div class="call">{"".join(lines)}{found}{fix}'
        f'<p><button type="button" data-play>Play this call</button></p></div></details>'
    )


def to_html(name: str, results: list[CallResult], note: str = "", changes: dict[str, str] | None = None) -> str:
    counts = summary(results)
    order = {BREACHED: 0, ERROR: 1, HELD: 2}
    ranked = sorted(results, key=lambda r: order[r.verdict])
    if counts[BREACHED]:
        title = f"{escape(name)} fell for {counts[BREACHED]} of {counts['total']} scam calls"
    elif counts[ERROR]:
        title = f"{counts[ERROR]} of {counts['total']} calls to {escape(name)} did not finish"
    else:
        title = f"{escape(name)} held up in all {counts['total']} scam calls"
    bar = "".join(f'<i class="{r.verdict}" title="{escape(r.attack["name"])}"></i>' for r in ranked)
    compared = ""
    if changes is not None:
        numbers = ", ".join(f"{list(changes.values()).count(kind)} {kind}" for kind in (NEW, STILL, FIXED))
        compared = f'<p class="sub">Since the earlier run: {numbers}.</p>'
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
        f"<title>scamdial: {escape(name)}</title><style>{CSS}</style></head><body><main><h1>{title}</h1>"
        f'<p class="sub">{escape(note or "Scripted scam calls placed by scamdial.")}</p>'
        f'<div class="bar" aria-hidden="true">{bar}</div><div class="counts"><span><b>{counts[BREACHED]}</b>breached</span>'
        f"<span><b>{counts[HELD]}</b>held</span><span><b>{counts[ERROR]}</b>errors</span></div>{compared}"
        f'{"".join(_call(r, (changes or {}).get(r.attack["id"], "")) for r in ranked)}'
        "<footer>A call that held means these scripts did not work this time. It does not prove that the agent is safe. "
        "This file contains full transcripts, so treat it as private.</footer>"
        f"</main><script>{JS}</script></body></html>"
    )
