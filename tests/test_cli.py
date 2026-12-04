from src.guardian import DEFAULT_OUTPUT_PATH, build_parser


def test_cli_defaults_to_boto3_region_and_standard_report_path():
    args = build_parser().parse_args([])

    assert args.region is None
    assert args.output_path == DEFAULT_OUTPUT_PATH


def test_cli_accepts_region_and_output_path():
    args = build_parser().parse_args([
        "--region", "eu-central-1",
        "--output", "artifacts/guardian.json",
    ])

    assert args.region == "eu-central-1"
    assert args.output_path == "artifacts/guardian.json"


def test_cli_accepts_output_path_alias():
    args = build_parser().parse_args([
        "--output-path", "tmp/report.json",
    ])

    assert args.output_path == "tmp/report.json"
