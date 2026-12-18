import subprocess
import sys
from pathlib import Path

def run_program(url):
    project = Path(__file__).resolve().parents[1]
    return subprocess.run(
        [sys.executable, str(project / "main.py")],
        input=url + "\n",
        capture_output=True,
        text=True,
        encoding="cp1251",
        timeout=10
    )
    
def test_medium_risk():
    result = run_program("http://example.com")
    assert "Средний" in result.stdout
    
def test_high_risk():
    result = run_program("http://secure-login-example.com/verify-account")
    assert "Высокий" in result.stdout    
        