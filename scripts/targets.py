import sys


def resolve(target, extra):
    py=sys.executable
    def test(*paths):return [[py,"-m","pytest",*paths,"-q"]]
    mapping={
      "up":[[py,"scripts/compose.py","up"]],
      "down":[[py,"scripts/compose.py","down"]],
      "dev-start":[[py,"scripts/dev.py","start"]],
      "dev-stop":[[py,"scripts/dev.py","stop"]],
      "dev-status":[[py,"scripts/dev.py","status"]],
      "contracts-check":[[py,"scripts/tool.py","c-abi"],[py,"-m","pytest","tests/contracts","-q"],[py,"scripts/tool.py","go","run","./cmd/contract-check","../contracts/samples.json"],[py,"scripts/tool.py","go","test","./internal/record"],[py,"scripts/tool.py","web","contracts"]],
      "migrate":[[py,"-m","alembic","-c","backend/alembic.ini","upgrade","head"]],
      "test-integration":test("tests/integration/test_ingest.py"),
      "test-projector":test("tests/unit/test_rules.py"),
      "test-file-identity":test("tests/unit/test_rules.py")+[[py,"scripts/tool.py","go","test","./internal/identity","./internal/normalize"]],
      "test-rules":test("tests/unit/test_rules.py","tests/integration/test_detection.py","tests/integration/test_detector_queue.py"),
      "test-snapshots":test("tests/integration/test_analysis.py","-k","snapshot"),
      "test-tools":test("tests/integration/test_analysis.py","-k","tool"),
      "test-jobs":test("tests/integration/test_analysis.py","-k","lease or cancel or budget or idempotency"),
      "test-analysis":test("tests/integration/test_analysis.py"),
      "test-analysis-security":test("tests/integration/test_analysis.py","-k","security or unserved or forged or invalid"),
      "test-agent":[[py,"scripts/tool.py","go","test","./..."]],
      "test-spool":[[py,"scripts/tool.py","go","test","./internal/spool","./internal/transport"]],
      "agent-build":[[py,"scripts/agent_build.py"]],
      "release-package":[[py,"scripts/agent_build.py"],[py,"scripts/package_release.py"]],
      "cloud-preflight":[[py,"scripts/cloud_preflight.py",*extra]],
      "test-release":test("tests/release"),
      "test-deploy":test("tests/deployment"),
      "deploy-build":[[py,"scripts/compose.py","build"]],
      "web-check":[[py,"scripts/tool.py","web","generate-types"],[py,"scripts/tool.py","web","build"]],
      "web-smoke":[[py,"scripts/tool.py","web","build"]],
      "web-e2e":[[py,"scripts/web_e2e.py"]],
      "replay-smoke":[[py,"scripts/replay.py","--smoke","--isolated"]],
      "replay-all":[[py,"scripts/replay.py","--all","--isolated"]],
      "ci":[[py,"scripts/check.py"],[py,"-m","pytest","tests/contracts","tests/unit","tests/integration","tests/deployment","tests/release","-q"],[py,"scripts/agent_build.py"],[py,"scripts/tool.py","go","test","./..."],[py,"scripts/tool.py","web","contracts"],[py,"scripts/tool.py","web","build"]],
      "deploy-check":[[py,"scripts/deploy_check.py"]],
      "resilience":test("tests/integration/test_resilience.py"),
      "loadtest":[[py,"experiments/loadtest.py",*extra]],
      "experiment":[[py,"experiments/run.py",*extra]],
      "evaluate":[[py,"experiments/evaluate.py",*extra]],
      "acceptance":[[py,"scripts/acceptance.py"]],
      "evidence-bundle":[[py,"scripts/evidence_bundle.py"]],
      "live-model":[[py,"scripts/live_model.py"]],
      "demo":[[py,"scripts/replay.py","--all"]],
    }
    if target not in mapping:raise SystemExit("unknown target: "+target)
    return mapping[target]
