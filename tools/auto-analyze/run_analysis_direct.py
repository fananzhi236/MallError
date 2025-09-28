#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from datetime import datetime

def run(cmd: list, cwd: str = None):
    print("$", " ".join(cmd))
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode != 0:
        print("STDOUT:", p.stdout)
        print("STDERR:", p.stderr, file=sys.stderr)
        print("Return code:", p.returncode)
        # 对于某些 CodeQL 命令，即使返回码不为 0 也继续执行
        if "bqrs decode" in " ".join(cmd) and "No results" in p.stderr:
            print("No results found, continuing...")
            return p.stdout
        raise SystemExit(p.returncode)
    return p.stdout

def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)

def main():
    if len(sys.argv) < 3:
        print("Usage: python run_analysis_direct.py <mall_repo_path> <output_dir>")
        raise SystemExit(2)

    repo = os.path.abspath(sys.argv[1])
    out_dir = os.path.abspath(sys.argv[2])
    ensure_dir(out_dir)
    
    print(f"开始分析项目: {repo}")
    print(f"输出目录: {out_dir}")

    db_dir = os.path.join(out_dir, "codeql-db")
    bq_dir = os.path.join(out_dir, "bq")
    ensure_dir(bq_dir)

    codeql = os.environ.get("CODEQL", "codeql")

    if not os.path.exists(db_dir):
        # 跳过构建，直接创建数据库
        print(f"Creating CodeQL database without build...")
        run([codeql, "database", "create", db_dir, "--language=java", f"--source-root={repo}", "--command=echo 'No build required'"])
    else:
        print(f"Reuse existing DB: {db_dir}")

    qlpacks = os.path.abspath(os.path.join(os.path.dirname(__file__), "ql", "src"))

    # Run API endpoints query
    api_bq = os.path.join(bq_dir, "api_endpoints.bqrs")
    try:
        run([codeql, "query", "run", os.path.join(qlpacks, "api", "ApiEndpoints.ql"), "-d", db_dir, "-o", api_bq])
        api_json = json.loads(run([codeql, "bqrs", "decode", api_bq, "--format=json"]))
    except Exception as e:
        print(f"API endpoints query failed: {e}")
        api_json = {"tuples": []}

    # Transform to report stubs per API
    reports_dir = os.path.join(out_dir, "reports")
    ensure_dir(reports_dir)

    rows = api_json.get("tuples", [])
    for row in rows:
        # m, qualifiedName, signature, httpMethod, path, controller
        api_id = f"{row[1]}#{row[2]}"
        report = {
            "apiId": api_id,
            "httpMethod": row[3],
            "path": row[4],
            "controller": row[5],
            "handlerSignature": row[2],
            "requestParams": [],
            "authChecks": [],
            "validationChecks": [],
            "callGraph": {"nodes": [], "edges": []},
            "dataflows": [],
            "securityFindings": [],
            "codeSnippets": [],
            "toolMeta": {
                "engine": "codeql",
                "version": run([codeql, "--version"]).strip(),
                "generatedAt": datetime.utcnow().isoformat() + "Z",
                "projectRoot": repo,
            },
        }
        with open(os.path.join(reports_dir, f"{api_id.replace('/', '_').replace(':', '_')}.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

    # Load reports into memory map
    reports = {}
    for fn in os.listdir(reports_dir):
        if fn.endswith(".json"):
            with open(os.path.join(reports_dir, fn), "r", encoding="utf-8") as f:
                data = json.load(f)
                reports[data["apiId"]] = data

    def save_reports():
        for r in reports.values():
            api_fn = os.path.join(reports_dir, f"{r['apiId'].replace('/', '_').replace(':', '_')}.json")
            with open(api_fn, "w", encoding="utf-8") as f:
                json.dump(r, f, ensure_ascii=False, indent=2)

    # Run callgraph
    cg_bq = os.path.join(bq_dir, "callgraph.bqrs")
    try:
        run([codeql, "query", "run", os.path.join(qlpacks, "callgraph", "ApiCallGraph.ql"), "-d", db_dir, "-o", cg_bq])
        cg_json = json.loads(run([codeql, "bqrs", "decode", cg_bq, "--format=json"]))
    except Exception as e:
        print(f"Callgraph query failed: {e}")
        cg_json = {"tuples": []}
    for row in cg_json.get("tuples", []):
        api_id = f"{row[1]}#{row[2]}"
        tgt_label = f"{row[3]}#{row[4]}"
        loc_file, loc_line = row[5], row[6]
        r = reports.get(api_id)
        if not r:
            continue
        # nodes
        if not any(n.get("id") == api_id for n in r["callGraph"]["nodes"]):
            r["callGraph"]["nodes"].append({"id": api_id, "label": row[1], "kind": "controller"})
        if not any(n.get("id") == tgt_label for n in r["callGraph"]["nodes"]):
            r["callGraph"]["nodes"].append({"id": tgt_label, "label": row[3], "kind": "other", "location": {"file": loc_file, "line": loc_line}})
        # edge
        r["callGraph"]["edges"].append({"from": api_id, "to": tgt_label, "reason": "call"})

    # Run dataflow
    df_bq = os.path.join(bq_dir, "dataflow_sql.bqrs")
    try:
        run([codeql, "query", "run", os.path.join(qlpacks, "dataflow", "DataflowToSQL.ql"), "-d", db_dir, "-o", df_bq])
        df_json = json.loads(run([codeql, "bqrs", "decode", df_bq, "--format=json", "--entities=all"]))
    except Exception as e:
        print(f"Dataflow query failed: {e}")
        df_json = {"tuples": []}
    # tuples: callableQName, callableSig, src, sink (paths)
    for row in df_json.get("tuples", []):
        api_id = f"{row[0]}#{row[1]}"
        r = reports.get(api_id)
        if not r:
            continue
        hops = []
        # decode path nodes may not be trivial; keep placeholders
        hops.append({"code": str(row[2]), "location": {"file": "", "line": 0}})
        hops.append({"code": str(row[3]), "location": {"file": "", "line": 0}})
        r["dataflows"].append({
            "source": "request",
            "sink": "sql",
            "sinkDetail": "",
            "hops": hops,
            "sanitizers": [],
            "guards": []
        })

    # Run security checks
    sec_bq = os.path.join(bq_dir, "security.bqrs")
    try:
        run([codeql, "query", "run", os.path.join(qlpacks, "security", "SecurityChecks.ql"), "-d", db_dir, "-o", sec_bq])
        sec_json = json.loads(run([codeql, "bqrs", "decode", sec_bq, "--format=json"]))
    except Exception as e:
        print(f"Security checks query failed: {e}")
        sec_json = {"tuples": []}
    for row in sec_json.get("tuples", []):
        api_id = f"{row[1]}#{row[2]}"
        typ, detail, fpath, line = row[3], row[4], row[5], row[6]
        r = reports.get(api_id)
        if not r:
            continue
        if typ == "auth-annotation":
            r.setdefault("authChecks", []).append({
                "type": "annotation",
                "detail": detail,
                "location": {"file": fpath, "line": line}
            })
        elif typ == "validation":
            r.setdefault("validationChecks", []).append({
                "type": "annotation",
                "detail": detail,
                "location": {"file": fpath, "line": line}
            })

    save_reports()
    print(f"分析完成！报告保存在: {reports_dir}")

if __name__ == "__main__":
    main()
