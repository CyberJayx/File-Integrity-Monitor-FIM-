import sys, pathlib, hashlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
import fileintegritymonitor as fim

def test_calculate_sha256_known_value(tmp_path):
    p=tmp_path/"a.txt"; p.write_bytes(b"abc")
    assert fim.calculate_sha256(p)==hashlib.sha256(b"abc").hexdigest()
def test_monitor_file_original_interface(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path); assert fim.monitor_file("secure_config.txt") is True
def test_baseline_clean_check(tmp_path):
    (tmp_path/"a.txt").write_text("one"); (tmp_path/"sub").mkdir(); (tmp_path/"sub/b.txt").write_text("two")
    r=fim.compare(fim.make_baseline(tmp_path), tmp_path)
    assert r["clean"] and r["unchanged_count"]==2
def test_modified_added_deleted(tmp_path):
    (tmp_path/"a.txt").write_text("one"); (tmp_path/"b.txt").write_text("two")
    base=fim.make_baseline(tmp_path)
    (tmp_path/"a.txt").write_text("changed"); (tmp_path/"c.txt").write_text("new"); (tmp_path/"b.txt").unlink()
    r=fim.compare(base,tmp_path)
    assert r["modified"]==["a.txt"] and r["added"]==["c.txt"] and r["deleted"]==["b.txt"] and not r["clean"]
def test_ignore_patterns(tmp_path):
    (tmp_path/"a.txt").write_text("one"); (tmp_path/"x.pyc").write_bytes(b"junk")
    base=fim.make_baseline(tmp_path); assert list(base["files"])==["a.txt"]
def test_custom_ignore(tmp_path):
    (tmp_path/"a.log").write_text("log"); (tmp_path/"a.txt").write_text("one")
    base=fim.make_baseline(tmp_path, ignore=["*.log"]); assert list(base["files"])==["a.txt"]
def test_timeline_csv(tmp_path):
    (tmp_path/"a.txt").write_text("one"); base=fim.make_baseline(tmp_path)
    (tmp_path/"a.txt").write_text("two"); r=fim.compare(base,tmp_path)
    csv_text=fim.timeline_csv(r)
    assert csv_text.startswith("checked_utc,change,path") and "modified,a.txt" in csv_text
def test_details_carry_hashes(tmp_path):
    (tmp_path/"a.txt").write_text("one"); base=fim.make_baseline(tmp_path)
    (tmp_path/"a.txt").write_text("two"); r=fim.compare(base,tmp_path)
    d=r["details"]["a.txt"]; assert d["old_sha256"]!=d["new_sha256"] and d["new_size"]==3
def test_demo_runs():
    out=fim.demo(); assert "PASSED" in out and "ALARM" in out
def test_single_file_root(tmp_path):
    p=tmp_path/"one.txt"; p.write_text("x")
    base=fim.make_baseline(p); assert list(base["files"])==["one.txt"]
    assert fim.compare(base,p)["clean"]

def test_permission_change_is_metadata_modified(tmp_path):
    import os, stat
    p=tmp_path/"a.conf"; p.write_text("x"); os.chmod(p,0o644)
    base=fim.make_baseline(tmp_path); os.chmod(p,0o777)
    r=fim.compare(base,tmp_path)
    assert r["metadata_modified"]==["a.conf"] and r["modified"]==[] and not r["clean"]
    assert r["details"]["a.conf"]["old_mode"]=="0o644" and r["details"]["a.conf"]["new_mode"]=="0o777"
    assert "metadata_modified,a.conf" in fim.timeline_csv(r)
def test_timestomp_mtime_backwards_is_metadata_modified(tmp_path):
    import os, time
    p=tmp_path/"a.txt"; p.write_text("x")
    base=fim.make_baseline(tmp_path)
    old=time.time()-86400*30; os.utime(p,(old,old))
    r=fim.compare(base,tmp_path)
    assert r["metadata_modified"]==["a.txt"] and not r["clean"]
def test_old_baseline_without_mode_does_not_false_positive(tmp_path):
    (tmp_path/"a.txt").write_text("x"); base=fim.make_baseline(tmp_path)
    for v in base["files"].values(): v.pop("mode",None)
    assert fim.compare(base,tmp_path)["clean"]
def test_content_change_stays_modified_not_metadata(tmp_path):
    import os
    p=tmp_path/"a.txt"; p.write_text("one"); base=fim.make_baseline(tmp_path)
    p.write_text("two"); os.chmod(p,0o777)
    r=fim.compare(base,tmp_path)
    assert r["modified"]==["a.txt"] and r["metadata_modified"]==[]
