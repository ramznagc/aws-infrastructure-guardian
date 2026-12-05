from src.guardian import (
    DEFAULT_HTML_OUTPUT_PATH,
    DEFAULT_OUTPUT_PATH,
    build_parser,
)


def test_cli_defaults_to_boto3_region_and_standard_report_paths():
    args = build_parser().parse_args([])

    assert args.region is None
    assert args.output_path == DEFAULT_OUTPUT_PATH
    assert args.html_output_path == DEFAULT_HTML_OUTPUT_PATH


def test_cli_accepts_region_and_json_and_html_output_paths():
    args = build_parser().parse_args([
        "--region", "eu-central-1",
        "--output", "artifacts/guardian.json",
        "--html-output", "artifacts/guardian.html",
    ])

    assert args.region == "eu-central-1"
    assert args.output_path == "artifacts/guardian.json"
    assert args.html_output_path == "artifacts/guardian.html"


def test_cli_accepts_output_path_aliases():
    args = build_parser().parse_args([
        "--output-path", "tmp/report.json",
        "--html-output-path", "tmp/report.html",
    ])

    assert args.output_path == "tmp/report.json"
    assert args.html_output_path == "tmp/report.html"
