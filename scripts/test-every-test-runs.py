#!/usr/bin/env python3
"""Every Go test behind a build tag of its own must run in some workflow.

A test that needs a browser or a stock peer sits behind a build tag, so the
ordinary test run never sees it: like a smoke detector in a cupboard nobody
opens. It runs only if a workflow names its tag, its package and its name.
This check reads every `go test` call in the workflows, and in the scripts
that they start, and names each such test that no call reaches.
"""
import pathlib
import re
import shlex
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# What the ordinary runs on GitHub's Linux and Windows machines have. Tests
# that need no more than this are run without being named.
ORDINARY = ({"integration", "linux", "unix", "amd64"}, {"windows", "amd64"})

# Tests that no workflow runs, each with the reason. An entry that is no
# longer needed fails the check too, so this list can only shrink honestly.
HERE = "passed on a development machine only; its stock peer is not set up in a workflow yet"
BESIDE = "passed on a development machine only; a workflow has its stock peer but does not name it yet"
NOT_RUN = {
    "TestAS1DeliveryIndependentApprovalLostReplyAndSignedReceiptReconcile": HERE,
    "TestAS2CommandProcess": "not a test of its own: other tests start it as a second process",
    "TestAS4PullFromStockHolodeckWithCallbackReceiptsAndReofferedMessages": BESIDE,
    "TestAS4PullOfferCollectedByStockHolodeckWithSignedCallbackReceipts": BESIDE,
    "TestAS4ReceiveFromStockHolodeckWithCallbackReceipts": BESIDE,
    "TestAcceleratedDownloadWANBenchmarkLossLatencyAndCompetingTraffic": BESIDE,
    "TestApprovedScriptsRunSealedInStockDocker": HERE,
    "TestContainerEvaluationDeploymentServesThroughTheGatewayAsNonRoot": HERE,
    "TestDirectorySignInNativeBrowserUsesTheDirectoryForm": HERE,
    "TestFullCustodyDiskRefusesHonestlyAndResumesAfterSpaceReturns": "needs a macOS disk image",
    "TestFullDatabaseVolumeRefusesByNameAndRecoversWithoutRestart": HERE,
    "TestLDAPSignInAgainstStockOpenLDAPOverTLS13": HERE,
    "TestMigrationCopiesAndComparesAStockSFTPGoEstate": HERE,
    "TestOFTP2DeliveryResumesACutFileWhereTheReceiverHoldsIt": BESIDE,
    "TestOIDCSignInNativeBrowserFollowsTheProviderButton": HERE,
    "TestOIDCSignInThroughStockDexAndOpenLDAP": HERE,
    "TestOIDCStepUpThroughStockKeycloakNativeBrowser": BESIDE,
    "TestRADIUSSignInNativeBrowserAsksForTheCode": BESIDE,
    "TestRetentionRestoreDrillReappliesTheLedger": HERE,
    "TestSAMLSignInNativeBrowserFollowsTheProviderButton": BESIDE,
    "TestSAMLStepUpThroughStockKeycloakNativeBrowser": BESIDE,
    "TestScriptRunCommandPublishesOnlyCompletedRuns": HERE,
    "TestStockFTPSProducerToAgentAndSeparatelyApprovedStockSFTP": "runs: scripts/qualify-stock-ftps-producer.py puts its name together",
}


def built(constraint, tags):
    """Whether Go builds a file with this //go:build line for these tags."""
    words = re.findall(r"[A-Za-z0-9_.]+|&&|\|\||[!()]", constraint)
    names = {"&&": " and ", "||": " or ", "!": " not ", "(": "(", ")": ")"}
    return eval("".join(names.get(w, str(w in tags)) for w in words), {"__builtins__": {}})


def calls(text):
    """The (tags, pattern, packages) of every `go.sh test` in shell text."""
    found = []
    for line in re.sub(r"\\\n\s*", " ", text).splitlines():
        for part in line.split("scripts/go.sh test ")[1:]:
            lexer = shlex.shlex(part, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            words = []
            for word in lexer:
                if set(word) <= set("();<>|&"):
                    break
                words.append(word)
            tags, pattern, packages = set(), "", []
            for i, word in enumerate(words):
                before = words[i - 1] if i else ""
                if word.startswith("-tags="):
                    tags = set(word[6:].split(","))
                elif before == "-tags":
                    tags = set(word.split(","))
                elif word.startswith("-run="):
                    pattern = word[5:]
                elif before == "-run":
                    pattern = word
                elif word.startswith("./"):
                    packages.append(word[2:])
            found.append((tags, pattern, packages))
    return found


def script_calls(text):
    """The same for a Python script, which passes its words as a list."""
    found = []
    for part in re.split(r"""["']scripts/go\.sh["'],\s*["']test["'],""", text)[1:]:
        words = re.findall(r'"([^"\n]*)"|\'([^\'\n]*)\'', part.split("])")[0][:4000])
        found += calls("scripts/go.sh test " + shlex.join(a or b for a, b in words))
    return found


def reaches(call, constraint, package, name):
    tags, pattern, packages = call
    if not built(constraint, tags | {"linux", "unix", "amd64"}):
        return False
    if not any(p.rstrip("/") == package or p == "..." or (p.endswith("/...") and (package + "/").startswith(p[:-3])) for p in packages):
        return False
    return re.search(pattern.split("/")[0], name) is not None


def tagged_tests():
    names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*_test.go"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
    for path in names:
        text = (ROOT / path).read_text()
        line = re.search(r"^//go:build (.+)$", text, re.M)
        if not line or any(built(line[1], tags) for tags in ORDINARY):
            continue
        for name in re.findall(r"^func (Test\w+)\(\w+ \*testing\.T\)", text, re.M):
            yield line[1], str(pathlib.PurePosixPath(path).parent), name


def workflow_calls():
    found, scripts = [], set()
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        text = path.read_text()
        found += calls(text)
        scripts |= set(re.findall(r"python3 (scripts/[\w-]+\.py)", text))
    for script in sorted(scripts):
        found += script_calls((ROOT / script).read_text())
    return found


class EveryTestRuns(unittest.TestCase):
    def test_every_tagged_test_is_run_by_a_workflow(self):
        found = workflow_calls()
        missing = {name for constraint, package, name in tagged_tests() if not any(reaches(c, constraint, package, name) for c in found)}
        self.assertEqual(sorted(missing - set(NOT_RUN)), [], "no workflow runs these tests")
        self.assertEqual(sorted(set(NOT_RUN) - missing), [], "listed as not run, but a workflow runs them or they are gone")

    def test_a_call_reaches_only_its_tags_packages_and_names(self):
        (call,) = calls("sh scripts/go.sh test -race -tags=integration,browser \\\n  -run '^Test(One|Two)$' -v ./internal/api > log\n")
        self.assertEqual(call, ({"integration", "browser"}, "^Test(One|Two)$", ["internal/api"]))
        self.assertTrue(reaches(call, "integration && browser && (linux || darwin)", "internal/api", "TestOne"))
        self.assertFalse(reaches(call, "integration && browser", "internal/api", "TestThree"))
        self.assertFalse(reaches(call, "integration && browser && mail", "internal/api", "TestOne"))
        self.assertFalse(reaches(call, "integration && browser", "internal/apis", "TestOne"))
        self.assertFalse(reaches(call, "integration && windows", "internal/api", "TestOne"))

    def test_a_script_call_is_read_like_a_shell_call(self):
        (call,) = script_calls("""run(["sh", "scripts/go.sh", "test", "-tags=peer", "-run", "^TestOne$", "./internal/api"])""")
        self.assertEqual(call, ({"peer"}, "^TestOne$", ["internal/api"]))


if __name__ == "__main__":
    unittest.main()
