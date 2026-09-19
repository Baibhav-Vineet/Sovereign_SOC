from soc.ingest import Scorer


def test_bruteforce_then_success_escalates_once():
    s = Scorer()
    t = 1000.0
    for i in range(8):
        s.score("Sep 20 10:00:00 web01 sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 1 ssh2", now=t + i)
    ev = s.score("Sep 20 10:01:00 web01 sshd[1]: Accepted password for admin from 203.0.113.9 port 2 ssh2", now=t + 20)
    assert ev.heuristic_tags == ["success_after_bruteforce"] and ev.heuristic_score >= 80
    assert s.should_emit(ev, 40, now=t + 20) and not s.should_emit(ev, 40, now=t + 30)  # cooldown


def test_benign_lines_stay_below_threshold():
    s = Scorer()
    ev = s.score("Sep 20 10:00:00 web01 sudo: bob : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/apt-get update")
    assert not s.should_emit(ev, 40)
