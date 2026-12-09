//! Errors are reported on stderr and as records after all good output.

mod common;
use common::{lines, run, run_tty};
use serde_json::Value;

fn assert_problem(p: &Value, path: &str, line: Option<u64>) {
    assert_eq!(p["kind"], "problem", "{p}");
    assert_eq!(p["command"], "nessie", "{p}");
    assert_eq!(p["path"], path, "{p}");
    assert_eq!(p["level"], "error", "{p}");
    assert!(p["rule"].as_str().is_some_and(|s| !s.is_empty()), "{p}");
    assert!(p["message"].as_str().is_some_and(|s| !s.is_empty()), "{p}");
    assert_eq!(p.get("line").and_then(Value::as_u64), line, "{p}");
}

#[test]
fn truncated_scan_reports_after_partial_and_buffered_results() {
    let mut xml = std::fs::read("testdata/scans/pro-10.nessus").unwrap();
    xml.truncate(xml.len() - 40);
    for verb in ["results", "hosts", "items", "merge"] {
        let r = run(&[verb], &xml);
        assert_eq!(r.code, 1, "{verb}: {}", r.stderr);
        let records = lines(&r.stdout);
        assert!(records.len() > 1, "{verb}: {}", r.stdout);
        assert!(records[..records.len() - 1].iter().all(|p| p["kind"] != "problem"), "{verb}: {}", r.stdout);
        let p = records.last().unwrap();
        assert_problem(p, "-", p["line"].as_u64());
        assert!(p["line"].as_u64().is_some_and(|n| n > 0), "{verb}: {p}");
        assert!(r.stderr.contains(p["message"].as_str().unwrap()), "{verb}: {}", r.stderr);
    }
    let r = run(&["scan"], &xml);
    assert_eq!(r.code, 1);
    assert_eq!(lines(&r.stdout).len(), 1);
    assert_problem(&lines(&r.stdout)[0], "-", lines(&r.stdout)[0]["line"].as_u64());
}

#[test]
fn errors_from_multiple_inputs_follow_all_successful_records() {
    let r = run(&["results", "no-such-first.nessus", "testdata/scans/compliance.nessus", "no-such-last.nessus"], b"");
    assert_eq!(r.code, 1);
    let records = lines(&r.stdout);
    assert_eq!(records.len(), 3, "{}", r.stdout);
    assert_eq!(records[0]["kind"], "nessus-result");
    assert_problem(&records[1], "no-such-first.nessus", None);
    assert_problem(&records[2], "no-such-last.nessus", None);
    assert!(r.stderr.contains("no-such-first.nessus") && r.stderr.contains("no-such-last.nessus"));
}

#[test]
fn bad_record_lines_are_reported_after_later_grouped_output() {
    let result = run(&["results", "testdata/scans/compliance.nessus"], b"").stdout;
    let input = format!("{result}not json\n{{\"kind\":\"nessus-result\",\"schema_version\":2}}\n{result}");
    for verb in ["items", "merge"] {
        let r = run(&[verb], input.as_bytes());
        assert_eq!(r.code, 1, "{verb}: {}", r.stderr);
        let records = lines(&r.stdout);
        assert!(records.len() >= 3, "{verb}: {}", r.stdout);
        let (good, problems) = records.split_at(records.len() - 2);
        assert!(!good.is_empty() && good.iter().all(|v| v["kind"] != "problem"), "{verb}: {}", r.stdout);
        assert_problem(&problems[0], "-", Some(2));
        assert_problem(&problems[1], "-", Some(3));
        assert!(r.stderr.contains("nessie: -:2:") && r.stderr.contains("nessie: -:3:"));
    }
}

#[test]
fn a_broken_new_side_of_diff_reports_after_partial_results() {
    let mut xml = std::fs::read("testdata/scans/pro-10.nessus").unwrap();
    xml.truncate(xml.len() - 40);
    let r = run(&["diff", "testdata/scans/retest-old.nessus", "-"], &xml);
    assert_eq!(r.code, 1, "{}", r.stderr);
    let records = lines(&r.stdout);
    assert!(records.len() > 1, "{}", r.stdout);
    assert!(records[..records.len() - 1].iter().all(|p| p["kind"] == "nessus-result"));
    let p = records.last().unwrap();
    assert_problem(p, "-", p["line"].as_u64());
    assert!(p["line"].as_u64().is_some_and(|n| n > 0));
}

#[test]
fn terminal_draws_good_records_and_keeps_errors_on_stderr() {
    let mut xml = std::fs::read("testdata/scans/pro-10.nessus").unwrap();
    xml.truncate(xml.len() - 40);
    let r = run_tty(&["hosts"], &xml, true);
    assert_eq!(r.code, 1);
    assert!(r.stdout.contains('│'), "{}", r.stdout);
    assert!(!r.stdout.contains("\"kind\":\"problem\""), "{}", r.stdout);
    assert!(r.stderr.contains("nessie: -:"));
    let json = run_tty(&["hosts", "--json"], &xml, true);
    assert_eq!(lines(&json.stdout).last().unwrap()["kind"], "problem");
}
