"""Run inside the demo-app container; inspect the actual response headers for paths."""
import json
import sys
import urllib.error
import urllib.request

from pathlib import Path
paths = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
results = []
for path in paths:
    try:
        with urllib.request.urlopen('http://127.0.0.1:8080' + path, timeout=5) as response:
            results.append({'path': path, 'status': response.status,
                            'x_content_type_options': response.headers.get('X-Content-Type-Options', '')})
    except urllib.error.HTTPError as e:
        results.append({'path': path, 'status': e.code,
                        'x_content_type_options': e.headers.get('X-Content-Type-Options', '')})
    except Exception as e:
        results.append({'path': path, 'error': type(e).__name__})
print(json.dumps({'probes': results}))
