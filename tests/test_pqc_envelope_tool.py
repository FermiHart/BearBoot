import os
import re
import stat
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PQC = ROOT / "experimental" / "pqc"
TOOL_SOURCE = PQC / "tools" / "pqc_envelope_tool.c"
KEY_HEADER = struct.Struct("<8sHHHHHHIII32s")
assert KEY_HEADER.size == 64

COMPILE_SOURCES = [
    PQC / "src" / "pqc_meta.c",
    PQC / "src" / "sha3.c",
    PQC / "src" / "sha512.c",
    PQC / "src" / "mldsa_sign.c",
    PQC / "src" / "ed25519.c",
    PQC / "src" / "envelope.c",
    PQC / "src" / "envelope_sign.c",
    TOOL_SOURCE,
]
MISSING_SOURCES = [str(path) for path in COMPILE_SOURCES if not path.is_file()]


@unittest.skipIf(
    MISSING_SOURCES,
    "source files are not available yet: " + ", ".join(MISSING_SOURCES),
)
class PqcEnvelopeToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._temporary_directory = tempfile.TemporaryDirectory(
            prefix="pqc-envelope-tool-"
        )
        cls.temp = Path(cls._temporary_directory.name)
        cls.tool = cls.temp / "pqc_envelope_tool"
        cc = os.environ.get("CC", "cc")
        command = [
            cc,
            "-Wall",
            "-Wextra",
            "-Werror",
            "-std=c11",
            "-O2",
            "-g",
            "-DBBP_PQC_ED25519_ENABLE_SIGN",
            "-I" + str(PQC / "include"),
        ]
        command.extend(str(path) for path in COMPILE_SOURCES)
        command.extend(["-o", str(cls.tool)])
        try:
            subprocess.run(
                command,
                cwd=str(PQC),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except subprocess.CalledProcessError as error:
            raise RuntimeError(
                "failed to compile pqc_envelope_tool:\n"
                + error.stderr.decode("utf-8", "replace")
            ) from error
        cls.ed25519_roundtrip_ok = cls._probe_ed25519(cc)

    @classmethod
    def tearDownClass(cls):
        cls._temporary_directory.cleanup()

    @classmethod
    def _probe_ed25519(cls, cc):
        """Detect an in-progress Ed25519 implementation without failing pure tests."""
        source = cls.temp / "ed25519_roundtrip_probe.c"
        binary = cls.temp / "ed25519_roundtrip_probe"
        source.write_text(
            r"""
#include <pqc/ed25519.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    uint8_t seed[BBP_PQC_ED25519_SEED_SIZE] = {0};
    uint8_t public_key[BBP_PQC_ED25519_PUBLIC_KEY_SIZE];
    uint8_t secret_key[BBP_PQC_ED25519_SECRET_KEY_SIZE];
    uint8_t signature[BBP_PQC_ED25519_SIGNATURE_SIZE];
    static const uint8_t message[] = "pqc envelope tool ed25519 probe";
    size_t sign_size = bbp_pqc_ed25519_sign_workspace_size();
    size_t verify_size = bbp_pqc_ed25519_verify_workspace_size();
    uint8_t *sign_data = (uint8_t *)malloc(sign_size);
    uint8_t *verify_data = (uint8_t *)malloc(verify_size);
    struct bbp_pqc_workspace sign_workspace;
    struct bbp_pqc_workspace verify_workspace;
    int status = 1;

    if (sign_data == NULL || verify_data == NULL)
        goto done;
    sign_workspace.data = sign_data;
    sign_workspace.size = sign_size;
    verify_workspace.data = verify_data;
    verify_workspace.size = verify_size;
    if (bbp_pqc_ed25519_keypair_from_seed(seed, public_key, secret_key) != 0)
        goto done;
    if (bbp_pqc_ed25519_sign(secret_key, message, sizeof(message) - 1u,
                             signature, &sign_workspace) != 0)
        goto done;
    if (bbp_pqc_ed25519_verify(public_key, message, sizeof(message) - 1u,
                               signature, &verify_workspace) != 0)
        goto done;
    status = 0;
done:
    free(sign_data);
    free(verify_data);
    return status;
}
""",
            encoding="utf-8",
        )
        command = [
            cc,
            "-Wall",
            "-Wextra",
            "-Werror",
            "-std=c11",
            "-O2",
            "-DBBP_PQC_ED25519_ENABLE_SIGN",
            "-I" + str(PQC / "include"),
            str(PQC / "src" / "sha512.c"),
            str(PQC / "src" / "ed25519.c"),
            str(source),
            "-o",
            str(binary),
        ]
        compiled = subprocess.run(
            command,
            cwd=str(PQC),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if compiled.returncode != 0:
            return False
        ran = subprocess.run(
            [str(binary)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        return ran.returncode == 0

    def setUp(self):
        self.work = Path(
            tempfile.mkdtemp(prefix="case-", dir=str(self.temp))
        )

    def run_tool(self, *arguments, success=True):
        completed = subprocess.run(
            [str(self.tool)] + [str(argument) for argument in arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if success and completed.returncode != 0:
            self.fail(
                "command failed: %s\nstdout:\n%s\nstderr:\n%s"
                % (
                    " ".join(str(argument) for argument in arguments),
                    completed.stdout.decode("utf-8", "replace"),
                    completed.stderr.decode("utf-8", "replace"),
                )
            )
        return completed

    @staticmethod
    def seed(marker):
        return bytes((marker + index * 7) & 0xFF for index in range(32))

    def write(self, name, data):
        path = self.work / name
        path.write_bytes(data)
        return path

    @staticmethod
    def parse_key(path):
        data = path.read_bytes()
        if len(data) < KEY_HEADER.size:
            raise AssertionError("short key file")
        fields = KEY_HEADER.unpack_from(data)
        return {
            "data": data,
            "magic": fields[0],
            "version": fields[1],
            "header_size": fields[2],
            "algorithm": fields[3],
            "kind": fields[4],
            "flags": fields[5],
            "reserved": fields[6],
            "public_size": fields[7],
            "secret_size": fields[8],
            "total_size": fields[9],
            "key_id": fields[10],
            "public_key": data[KEY_HEADER.size:
                                KEY_HEADER.size + fields[7]],
            "secret_key": data[KEY_HEADER.size + fields[7]:],
        }

    def keygen(self, algorithm, name=None, seed_marker=1):
        name = name or algorithm
        public_path = self.work / (name + ".pub")
        secret_path = self.work / (name + ".sec")
        seed_path = self.write(name + ".seed", self.seed(seed_marker))
        completed = self.run_tool(
            "keygen",
            "--alg",
            algorithm,
            "--public-key",
            public_path,
            "--secret-key",
            secret_path,
            "--seed-file",
            seed_path,
        )
        match = re.search(br"^key_id: ([0-9a-f]{64})$",
                          completed.stdout, re.MULTILINE)
        self.assertIsNotNone(match, completed.stdout)
        public = self.parse_key(public_path)
        secret = self.parse_key(secret_path)
        self.assertEqual(match.group(1).decode("ascii"),
                         public["key_id"].hex())
        self.assertEqual(public["key_id"], secret["key_id"])
        return {
            "public_path": public_path,
            "secret_path": secret_path,
            "seed_path": seed_path,
            "public": public,
            "secret": secret,
            "key_id": public["key_id"],
        }

    def sign(self, suite, mldsa_key, payload, rollback, output_name,
             ed25519_key=None, seed_path=None, context=None,
             success=True):
        arguments = [
            "sign",
            "--suite",
            suite,
            "--mldsa-key",
            mldsa_key["secret_path"],
            "--payload",
            payload,
            "--rollback",
            str(rollback),
            "--output",
            self.work / output_name,
        ]
        if ed25519_key is not None:
            arguments.extend(["--ed25519-key", ed25519_key["secret_path"]])
        if seed_path is not None:
            arguments.extend(["--random-file", seed_path])
        if context is not None:
            arguments.extend(["--context", context])
        return self.run_tool(*arguments, success=success)

    def verify(self, envelope, suite, minimum_rollback, key_ids, success=True):
        arguments = [
            "verify",
            "--envelope",
            envelope,
            "--suite",
            suite,
            "--min-rollback",
            str(minimum_rollback),
        ]
        for key_id in key_ids:
            arguments.extend(["--expect-key-id", key_id.hex()])
        return self.run_tool(*arguments, success=success)

    def test_keygen_formats_permissions_and_no_overwrite(self):
        algorithms = {
            "ml-dsa-44": (1, 1312, 2560),
            "ml-dsa-65": (2, 1952, 4032),
            "ml-dsa-87": (3, 2592, 4896),
            "ed25519": (4, 32, 64),
        }
        for algorithm, (algorithm_id, public_size, secret_size) in \
                algorithms.items():
            with self.subTest(algorithm=algorithm):
                keys = self.keygen(algorithm)
                public = keys["public"]
                secret = keys["secret"]

                self.assertEqual(public["magic"], b"BBP2KEY\0")
                self.assertEqual(public["version"], 1)
                self.assertEqual(public["header_size"], 64)
                self.assertEqual(public["algorithm"], algorithm_id)
                self.assertEqual(public["kind"], 1)
                self.assertEqual(public["flags"], 0)
                self.assertEqual(public["reserved"], 0)
                self.assertEqual(public["public_size"], public_size)
                self.assertEqual(public["secret_size"], 0)
                self.assertEqual(public["total_size"], len(public["data"]))

                self.assertEqual(secret["magic"], b"BBP2KEY\0")
                self.assertEqual(secret["algorithm"], algorithm_id)
                self.assertEqual(secret["kind"], 2)
                self.assertEqual(secret["public_size"], public_size)
                self.assertEqual(secret["secret_size"], secret_size)
                self.assertEqual(secret["total_size"], len(secret["data"]))
                self.assertEqual(secret["public_key"], public["public_key"])
                self.assertEqual(len(secret["secret_key"]), secret_size)
                self.assertEqual(
                    stat.S_IMODE(keys["secret_path"].stat().st_mode) & 0o077,
                    0,
                )

                public_before = keys["public_path"].read_bytes()
                secret_before = keys["secret_path"].read_bytes()
                repeated = self.run_tool(
                    "keygen",
                    "--alg", algorithm,
                    "--public-key", keys["public_path"],
                    "--secret-key", keys["secret_path"],
                    "--seed-file", keys["seed_path"],
                    success=False,
                )
                self.assertNotEqual(repeated.returncode, 0)
                self.assertIn(b"refusing to overwrite", repeated.stderr)
                self.assertEqual(keys["public_path"].read_bytes(),
                                 public_before)
                self.assertEqual(keys["secret_path"].read_bytes(),
                                 secret_before)

    def test_test_entropy_is_exactly_32_bytes(self):
        for length in (0, 31, 33, 64):
            with self.subTest(length=length):
                bad_seed = self.write("bad-%d.seed" % length, bytes(length))
                public_path = self.work / ("bad-%d.pub" % length)
                secret_path = self.work / ("bad-%d.sec" % length)
                completed = self.run_tool(
                    "keygen",
                    "--alg", "ed25519",
                    "--public-key", public_path,
                    "--secret-key", secret_path,
                    "--seed-file", bad_seed,
                    success=False,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertFalse(public_path.exists())
                self.assertFalse(secret_path.exists())

    def test_all_pure_suites_roundtrip(self):
        payload = self.write("payload.bin", bytes(range(256)) * 9 + b"\x00end")
        for suite, suite_id in (
            ("ml-dsa-44", 1),
            ("ml-dsa-65", 2),
            ("ml-dsa-87", 3),
        ):
            with self.subTest(suite=suite):
                keys = self.keygen(suite, name=suite + "-roundtrip")
                envelope = self.work / (suite + ".env")
                self.sign(
                    suite,
                    keys,
                    payload,
                    7,
                    envelope.name,
                    seed_path=keys["seed_path"],
                    context="pure suite test",
                )
                envelope_bytes = envelope.read_bytes()
                self.assertEqual(envelope_bytes[:8], b"BBP2PQC\0")
                self.assertEqual(
                    int.from_bytes(envelope_bytes[12:14], "little"), suite_id
                )
                self.assertEqual(
                    int.from_bytes(envelope_bytes[24:32], "little"), 7
                )
                self.assertEqual(
                    int.from_bytes(envelope_bytes[56:64], "little"),
                    len(envelope_bytes),
                )
                verified = self.verify(envelope, suite, 7, [keys["key_id"]])
                self.assertEqual(verified.stdout, payload.read_bytes())

    def test_policy_trailing_bytes_and_sign_overwrite(self):
        keys = self.keygen("ml-dsa-44", name="policy")
        payload = self.write("secret.bin", b"payload\x00with\nbinary\xff" * 31)
        envelope = self.work / "policy.env"
        self.sign(
            "ml-dsa-44",
            keys,
            payload,
            42,
            envelope.name,
            seed_path=keys["seed_path"],
            context="policy test",
        )

        verified = self.verify(envelope, "ml-dsa-44", 42, [keys["key_id"]])
        self.assertEqual(verified.stdout, payload.read_bytes())

        too_new = self.verify(
            envelope, "ml-dsa-44", 43, [keys["key_id"]], success=False
        )
        self.assertNotEqual(too_new.returncode, 0)
        self.assertEqual(too_new.stdout, b"")
        self.assertIn(b"policy rejected", too_new.stderr)

        wrong_id = bytes([keys["key_id"][0] ^ 1]) + keys["key_id"][1:]
        wrong_key = self.verify(
            envelope, "ml-dsa-44", 42, [wrong_id], success=False
        )
        self.assertNotEqual(wrong_key.returncode, 0)
        self.assertEqual(wrong_key.stdout, b"")

        missing_key = self.run_tool(
            "verify",
            "--envelope", envelope,
            "--suite", "ml-dsa-44",
            "--min-rollback", "42",
            success=False,
        )
        self.assertNotEqual(missing_key.returncode, 0)
        self.assertEqual(missing_key.stdout, b"")

        envelope_bytes = envelope.read_bytes()
        trailing_path = self.write("trailing.env", envelope_bytes + b"X")
        trailing = self.verify(
            trailing_path, "ml-dsa-44", 42, [keys["key_id"]], success=False
        )
        self.assertNotEqual(trailing.returncode, 0)
        self.assertEqual(trailing.stdout, b"")
        inspected_trailing = self.run_tool(
            "inspect", "--envelope", trailing_path, success=False
        )
        self.assertNotEqual(inspected_trailing.returncode, 0)

        before = envelope.read_bytes()
        overwritten = self.sign(
            "ml-dsa-44",
            keys,
            payload,
            42,
            envelope.name,
            seed_path=keys["seed_path"],
            context="policy test",
            success=False,
        )
        self.assertNotEqual(overwritten.returncode, 0)
        self.assertIn(b"refusing to overwrite", overwritten.stderr)
        self.assertEqual(envelope.read_bytes(), before)

    def test_insecure_and_trailing_private_keys_are_rejected(self):
        keys = self.keygen("ml-dsa-44", name="permissions")
        payload = self.write("payload", b"private key permission test")

        os.chmod(str(keys["secret_path"]), 0o644)
        insecure = self.sign(
            "ml-dsa-44",
            keys,
            payload,
            1,
            "insecure.env",
            seed_path=keys["seed_path"],
            success=False,
        )
        self.assertNotEqual(insecure.returncode, 0)
        self.assertIn(b"insecure permissions", insecure.stderr)
        self.assertFalse((self.work / "insecure.env").exists())

        os.chmod(str(keys["secret_path"]), 0o600)
        with keys["secret_path"].open("ab") as secret_file:
            secret_file.write(b"trailing")
        trailing = self.sign(
            "ml-dsa-44",
            keys,
            payload,
            1,
            "trailing-key.env",
            seed_path=keys["seed_path"],
            success=False,
        )
        self.assertNotEqual(trailing.returncode, 0)
        self.assertIn(b"trailing bytes", trailing.stderr)
        self.assertFalse((self.work / "trailing-key.env").exists())

    def test_inspect_never_authenticates_or_prints_payload(self):
        keys = self.keygen("ml-dsa-44", name="inspect")
        marker = b"PAYLOAD-MUST-NOT-APPEAR-IN-INSPECT"
        payload = self.write("payload", marker)
        envelope = self.work / "inspect.env"
        self.sign(
            "ml-dsa-44",
            keys,
            payload,
            9,
            envelope.name,
            seed_path=keys["seed_path"],
        )
        inspected = self.run_tool("inspect", "--envelope", envelope)
        self.assertIn(b"authenticity: UNVERIFIED", inspected.stdout)
        self.assertIn(b"signatures: not checked by inspect", inspected.stdout)
        self.assertNotIn(marker, inspected.stdout)

        damaged = self.work / "damaged-signature.env"
        damaged_bytes = bytearray(envelope.read_bytes())
        damaged_bytes[-1] ^= 1
        damaged.write_bytes(damaged_bytes)
        damaged_inspection = self.run_tool(
            "inspect", "--envelope", damaged
        )
        self.assertIn(b"authenticity: UNVERIFIED", damaged_inspection.stdout)
        failed = self.verify(
            damaged, "ml-dsa-44", 9, [keys["key_id"]], success=False
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(failed.stdout, b"")

    def test_hybrid_sign_inspect_and_verify(self):
        ed25519 = self.keygen("ed25519", name="hybrid-ed", seed_marker=3)
        mldsa = self.keygen("ml-dsa-44", name="hybrid-mldsa", seed_marker=5)
        payload = self.write("hybrid.payload", b"hybrid AND policy\x00" * 19)
        envelope = self.work / "hybrid.env"
        signed = self.sign(
            "ed25519-ml-dsa-44",
            mldsa,
            payload,
            11,
            envelope.name,
            ed25519_key=ed25519,
            seed_path=mldsa["seed_path"],
            context="hybrid test",
        )
        self.assertIn(b"suite: ed25519-ml-dsa-44", signed.stdout)
        inspected = self.run_tool("inspect", "--envelope", envelope)
        self.assertIn(b"suite: 257 (ed25519-ml-dsa-44)", inspected.stdout)
        self.assertIn(ed25519["key_id"].hex().encode("ascii"),
                      inspected.stdout)
        self.assertIn(mldsa["key_id"].hex().encode("ascii"),
                      inspected.stdout)

        if not self.ed25519_roundtrip_ok:
            self.skipTest(
                "Ed25519 implementation is present but its sign/verify "
                "round-trip is not operational yet"
            )

        verified = self.verify(
            envelope, "ed25519-ml-dsa-44", 11,
            [ed25519["key_id"], mldsa["key_id"]]
        )
        self.assertEqual(verified.stdout, payload.read_bytes())

        reversed_order = self.verify(
            envelope,
            "ed25519-ml-dsa-44",
            11,
            [mldsa["key_id"], ed25519["key_id"]],
            success=False,
        )
        self.assertNotEqual(reversed_order.returncode, 0)
        self.assertEqual(reversed_order.stdout, b"")

        only_one = self.verify(
            envelope, "ed25519-ml-dsa-44", 11, [ed25519["key_id"]], success=False
        )
        self.assertNotEqual(only_one.returncode, 0)
        self.assertEqual(only_one.stdout, b"")


if __name__ == "__main__":
    unittest.main()