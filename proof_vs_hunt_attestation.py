#!/usr/bin/env python3

"""TOOL, ATTESTATION. Signed record and verifier for the Proof-vs-Hunt Meter, one file.

Checks the signature and hash chain on the claim below. Does not rerun anything

and contains none of the checking engine. Usage: python3 proof_vs_hunt_attestation.py"""

import json, hashlib


RECORD = { 'attestation': { 'chain': [ '73321d64ef1148e0fd9b874113a7f0e0915cf5bb8cc990c26fae060df4868013',

'4112ada0649c294023fcc855cbcde22f55d59cd26ddec12bf8b783261be623a8',

'0667fb2ff20e96e05d325926efb6e3651edfe3f55b0ca215c97b6a40a24aaab4'],

'entries': [ { 'code_fingerprint': '23a1330a1f8aef02d55ef17f97a316dee2e6a0059aa0752826c3ad738643aabf'},

{ 'claim_sha256': '6af326c456f02875ae09a4ce69830014013450f9f027bd143f2af802c5fc436a'},

{ 'result': { 'claim': '3 of 4 real chip designs tested show a '

'proof-cost wall. Proving zero bugs gets '

'far more expensive as the design grows. '

'The 4th design is control logic, not '

'arithmetic, and shows no wall.',

'designs': { 'adder (hand-built)': { 'kind': 'arithmetic',

'wall': True},

'ibex multiply-accumulate (real, public)': { 'kind': 'arithmetic',

'wall': True},

'multiplier (hand-built)': { 'kind': 'arithmetic',

'wall': True},

'picorv32 divider, unrolled (real, public)': { 'kind': 'arithmetic',

'wall': True},

'picorv32 fast multiplier (real, public)': { 'kind': 'arithmetic',

'wall': True},

'picorv32 priority arbiter (real, public)': { 'kind': 'control '

'logic',

'wall': False}},

'measured_table': { 'adder_hunt': [ { 'counterexample_found': True,

'seconds': 0.0002,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.001,

'width': 32},

{ 'counterexample_found': True,

'seconds': 0.0109,

'width': 128},

{ 'counterexample_found': True,

'seconds': 0.0868,

'width': 512}],

'adder_proof': [ { 'counterexample_found': False,

'seconds': 0.0012,

'width': 8},

{ 'counterexample_found': False,

'seconds': 0.0045,

'width': 32},

{ 'counterexample_found': False,

'seconds': 0.0279,

'width': 128},

{ 'counterexample_found': False,

'seconds': 0.3372,

'width': 512}],

'multiplier_hunt': [ { 'counterexample_found': True,

'seconds': 0.0002,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0005,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0015,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0036,

'width': 8}],

'multiplier_proof': [ { 'counterexample_found': False,

'seconds': 0.0003,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0039,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.1677,

'width': 6},

{ 'counterexample_found': False,

'seconds': 7.4295,

'width': 8}],

'oss_arbiter_hunt': [ { 'counterexample_found': True,

'seconds': 0.0003,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.0009,

'width': 32},

{ 'counterexample_found': True,

'seconds': 0.0038,

'width': 128},

{ 'counterexample_found': True,

'seconds': 0.0108,

'width': 256}],

'oss_arbiter_proof': [ { 'counterexample_found': False,

'seconds': 0.0006,

'width': 8},

{ 'counterexample_found': False,

'seconds': 0.0053,

'width': 32},

{ 'counterexample_found': False,

'seconds': 0.0394,

'width': 128},

{ 'counterexample_found': False,

'seconds': 0.181,

'width': 256}],

'oss_div_hunt': [ { 'counterexample_found': True,

'seconds': 0.0003,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0012,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.1855,

'width': 12},

{ 'counterexample_found': True,

'seconds': 0.0048,

'width': 16}],

'oss_div_proof': [ { 'counterexample_found': False,

'seconds': 0.0018,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.1009,

'width': 8},

{ 'counterexample_found': False,

'seconds': 2.8842,

'width': 12},

{ 'counterexample_found': False,

'seconds': 47.493,

'width': 16}],

'oss_mac_hunt': [ { 'counterexample_found': True,

'seconds': 0.0004,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0042,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0431,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0026,

'width': 8}],

'oss_mac_proof': [ { 'counterexample_found': False,

'seconds': 0.0006,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0793,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.7503,

'width': 6},

{ 'counterexample_found': False,

'seconds': 3.2439,

'width': 8}],

'oss_mul_hunt': [ { 'counterexample_found': True,

'seconds': 0.0001,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0011,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0032,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0014,

'width': 8}],

'oss_mul_proof': [ { 'counterexample_found': False,

'seconds': 0.0002,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0037,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.2048,

'width': 6},

{ 'counterexample_found': False,

'seconds': 7.6357,

'width': 8}]},

'note': 'Real designs are from public open source '

'projects: picorv32 and Ibex. This attests '

'to the measurement only, not the method. '

'The checking engine is not published.'}}],

'final_hash': '0667fb2ff20e96e05d325926efb6e3651edfe3f55b0ca215c97b6a40a24aaab4',

'made': '2026-12-25T00:05:54Z (self-reported)',

'public_key': '2bbe2a948990aeb342fb405c8f4613197de80b58cc70b4d78864b047042ea143',

'signature': 'e524967d9686c8558d8282a6851175b7af618370889988db776e91e4d528ce1d1f1ee6c9b9982e205275361dea4da74275249664bdb7961155aebad50745300f'},

'claim': { 'claim': '3 of 4 real chip designs tested show a proof-cost wall. Proving zero bugs '

'gets far more expensive as the design grows. The 4th design is control '

'logic, not arithmetic, and shows no wall.',

'designs': { 'adder (hand-built)': {'kind': 'arithmetic', 'wall': True},

'ibex multiply-accumulate (real, public)': { 'kind': 'arithmetic',

'wall': True},

'multiplier (hand-built)': {'kind': 'arithmetic', 'wall': True},

'picorv32 divider, unrolled (real, public)': { 'kind': 'arithmetic',

'wall': True},

'picorv32 fast multiplier (real, public)': { 'kind': 'arithmetic',

'wall': True},

'picorv32 priority arbiter (real, public)': { 'kind': 'control logic',

'wall': False}},

'measured_table': { 'adder_hunt': [ { 'counterexample_found': True,

'seconds': 0.0002,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.001,

'width': 32},

{ 'counterexample_found': True,

'seconds': 0.0109,

'width': 128},

{ 'counterexample_found': True,

'seconds': 0.0868,

'width': 512}],

'adder_proof': [ { 'counterexample_found': False,

'seconds': 0.0012,

'width': 8},

{ 'counterexample_found': False,

'seconds': 0.0045,

'width': 32},

{ 'counterexample_found': False,

'seconds': 0.0279,

'width': 128},

{ 'counterexample_found': False,

'seconds': 0.3372,

'width': 512}],

'multiplier_hunt': [ { 'counterexample_found': True,

'seconds': 0.0002,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0005,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0015,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0036,

'width': 8}],

'multiplier_proof': [ { 'counterexample_found': False,

'seconds': 0.0003,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0039,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.1677,

'width': 6},

{ 'counterexample_found': False,

'seconds': 7.4295,

'width': 8}],

'oss_arbiter_hunt': [ { 'counterexample_found': True,

'seconds': 0.0003,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.0009,

'width': 32},

{ 'counterexample_found': True,

'seconds': 0.0038,

'width': 128},

{ 'counterexample_found': True,

'seconds': 0.0108,

'width': 256}],

'oss_arbiter_proof': [ { 'counterexample_found': False,

'seconds': 0.0006,

'width': 8},

{ 'counterexample_found': False,

'seconds': 0.0053,

'width': 32},

{ 'counterexample_found': False,

'seconds': 0.0394,

'width': 128},

{ 'counterexample_found': False,

'seconds': 0.181,

'width': 256}],

'oss_div_hunt': [ { 'counterexample_found': True,

'seconds': 0.0003,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0012,

'width': 8},

{ 'counterexample_found': True,

'seconds': 0.1855,

'width': 12},

{ 'counterexample_found': True,

'seconds': 0.0048,

'width': 16}],

'oss_div_proof': [ { 'counterexample_found': False,

'seconds': 0.0018,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.1009,

'width': 8},

{ 'counterexample_found': False,

'seconds': 2.8842,

'width': 12},

{ 'counterexample_found': False,

'seconds': 47.493,

'width': 16}],

'oss_mac_hunt': [ { 'counterexample_found': True,

'seconds': 0.0004,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0042,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0431,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0026,

'width': 8}],

'oss_mac_proof': [ { 'counterexample_found': False,

'seconds': 0.0006,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0793,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.7503,

'width': 6},

{ 'counterexample_found': False,

'seconds': 3.2439,

'width': 8}],

'oss_mul_hunt': [ { 'counterexample_found': True,

'seconds': 0.0001,

'width': 2},

{ 'counterexample_found': True,

'seconds': 0.0011,

'width': 4},

{ 'counterexample_found': True,

'seconds': 0.0032,

'width': 6},

{ 'counterexample_found': True,

'seconds': 0.0014,

'width': 8}],

'oss_mul_proof': [ { 'counterexample_found': False,

'seconds': 0.0002,

'width': 2},

{ 'counterexample_found': False,

'seconds': 0.0037,

'width': 4},

{ 'counterexample_found': False,

'seconds': 0.2048,

'width': 6},

{ 'counterexample_found': False,

'seconds': 7.6357,

'width': 8}]},

'note': 'Real designs are from public open source projects: picorv32 and Ibex. This '

'attests to the measurement only, not the method. The checking engine is not '

'published.'},

'claim_sha256': '6af326c456f02875ae09a4ce69830014013450f9f027bd143f2af802c5fc436a'}


def sha(b):

return hashlib.sha256(b).hexdigest()


def chain(entries):

h = "0" * 64

out = []

for e in entries:

h = sha((h + json.dumps(e, sort_keys=True)).encode())

out.append(h)

return out


def verify(record):

problems = []

att = record["attestation"]


recomputed_claim_sha = sha(json.dumps(record["claim"], sort_keys=True).encode())

if recomputed_claim_sha != record["claim_sha256"]:

problems.append("the claim above does not match its own recorded hash")


if chain(att["entries"]) != att["chain"]:

problems.append("hash chain is broken -- this record was altered after it was made")


if "signature" in att and att["signature"]:

from cryptography.hazmat.primitives.asymmetric import ed25519

try:

pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(att["public_key"]))

pub.verify(bytes.fromhex(att["signature"]), att["final_hash"].encode())

except Exception:

problems.append("signature does not verify -- this record was not signed by the claimed key, or was altered")

else:

problems.append("record carries no signature to check")


return problems


def main():

problems = verify(RECORD)


print("Claim:", RECORD["claim"]["claim"])

print()

if problems:

print("NOT VERIFIED:")

for p in problems:

print(" -", p)

raise SystemExit(1)


print("VERIFIED: this record is internally consistent and genuinely signed by the published key.")

print("Signed:", RECORD["attestation"]["made"])

print()

print("This confirms the numbers below have not been altered since they were signed.")

print("It does NOT let you rerun the check yourself -- the checking engine is not published.")

print()

for name, info in RECORD["claim"]["designs"].items():

print(f" {name:46s} [{info['kind']:14s}] wall: {info['wall']}")


if __name__ == "__main__":

main()
