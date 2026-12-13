"""Save a redacted JSON report and/or self-contained Jinja2 HTML report."""

import json
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape


def save_reports(report, format_name, folder):
    destination = Path(folder)
    destination.mkdir(parents=True, exist_ok=True)
    created = []
    if format_name in ("json", "both"):
        path = destination / "websentry-results.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        created.append(path)
    if format_name in ("html", "both"):
        template_folder = Path(__file__).parent / "templates"
        environment = Environment(
            loader=FileSystemLoader(str(template_folder)),
            autoescape=select_autoescape(["html", "xml"])
        )
        template = environment.get_template("report.html")
        path = destination / "websentry-report.html"
        path.write_text(template.render(report=report), encoding="utf-8")
        created.append(path)
    return created
