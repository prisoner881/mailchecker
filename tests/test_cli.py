import io

import pytest
from rich.console import Console

from mailchecker import BANNER, __version__
from mailchecker.cli import build_parser, main, output_format


def test_version_is_0_2_10():
    assert __version__ == "0.2.10"
    assert BANNER == "mailchecker 0.2.10"


def test_version_flag(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.strip() == "mailchecker 0.2.10"


def test_banner_on_a_terminal_is_framed_and_names_the_tool():
    from mailchecker.banner import render

    buf = io.StringIO()
    render(Console(file=buf, force_terminal=True, width=100, color_system="truecolor"))
    out = buf.getvalue()
    assert "mailchecker" in out and "v0.2.10" in out
    assert "Checks a domain's mail DNS" in out and "open-relay probe runs only when asked" in out
    assert "╭" in out and "\x1b[" in out  # framed and coloured


def test_banner_off_a_terminal_is_the_plain_line():
    from mailchecker.banner import render

    buf = io.StringIO()
    render(Console(file=buf, force_terminal=False))
    assert buf.getvalue() == "mailchecker 0.2.10\n"


def test_banner_goes_to_stderr_and_no_domains_is_exit_2(capsys):
    assert main([]) == 2
    out, err = capsys.readouterr()
    assert err.splitlines()[0] == "mailchecker 0.2.10"
    assert "mailchecker 0.2.10" not in out


def test_output_format_from_extension():
    p = build_parser()
    assert output_format(p.parse_args(["x.com"])) == "console"
    assert output_format(p.parse_args(["x.com", "-o", "r.csv"])) == "csv"
    assert output_format(p.parse_args(["x.com", "-o", "r.json"])) == "json"
    assert output_format(p.parse_args(["x.com", "-o", "r.json", "--format", "csv"])) == "csv"
