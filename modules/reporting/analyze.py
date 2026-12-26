"""Render complete evidence-linked reports from structured data without active HTML."""
import html
import json
import sys


def render(report):
    """Escape all evidence-derived content and retain every coverage row."""
    if not isinstance(report, dict) or report.get('schema') != 1:
        raise ValueError('Invalid report')
    esc=lambda value:html.escape(str(value),quote=True)
    rows=''.join('<tr><td>'+esc(c.get('id'))+'</td><td>'+esc(c.get('status'))+'</td><td>'+esc(c.get('reason'))+'</td></tr>' for c in report.get('checks',[]))
    findings=''.join('<li><strong>'+esc(f.get('title'))+'</strong> '+esc(f.get('detail'))+' ['+esc(f.get('artifact'))+']</li>' for f in report.get('findings',[]))
    limitations=''.join('<li>'+esc(value)+'</li>' for value in report.get('limitations',[]))
    return '<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;"><title>guard case report</title><style>body{font:16px system-ui;max-width:1100px;margin:40px auto;padding:24px}td,th{border:1px solid #ccc;padding:10px;text-align:left}table{border-collapse:collapse;width:100%}h1{color:#225942}</style><h1>guard — Alpha</h1><p>NOT FOR PRODUCTION. A negative scan cannot prove a device is safe.</p><h2>'+esc(report.get('conclusion'))+'</h2><p>Case: '+esc(report.get('case_id'))+'</p><h2>Coverage</h2><table><tr><th>Check</th><th>Status</th><th>Scope / limitation</th></tr>'+rows+'</table><h2>Observations</h2><ul>'+findings+'</ul><h2>Limitations</h2><ul>'+limitations+'</ul></html>'


if __name__=='__main__':
    data=sys.stdin.buffer.read(8*1024*1024+1)
    if len(data)>8*1024*1024:
        raise SystemExit('Report input too large')
    sys.stdout.write(render(json.loads(data)))
