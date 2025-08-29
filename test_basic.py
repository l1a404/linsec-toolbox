
from linsec_toolbox import cli

def test_passgen_len():
    pwd = cli.passgen(length=24, use_symbols=False, no_digits=False, no_upper=False)
    assert len(pwd) == 24
