# Test results

All tests are `unittest` cases under `tests/`. Run them with:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
```

**Result: 73 tests, all pass (`OK`).** Every row below lists the expected
result and a short explanation; the actual result matched the expected one in
every case (PASS).

Coverage: normal (honest) behaviour, invalid inputs, and replay attempts, as the
handout asks — across Milestone 1 (channel, login, requests, certificates),
Milestone 2 (Shamir/Feldman sharing, verifiable opening) and Milestone 3
(ballots, range proof, tally), plus the signed complaints.

## Encoding and framing

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_canonical_json_sorts_keys_and_removes_spaces` | identical bytes for the same object | PASS | signatures and hashes are over canonical JSON, so both sides must serialise identically |
| `test_round_trip` (framing) | a framed message decodes back to itself | PASS | the length-prefixed wire framing is lossless |

## Certificates (M1)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_valid_certificate_accepted` | a founder-signed cert verifies | PASS | the normal trust path works |
| `test_signed_by_someone_else_refused` | reject | PASS | only the founder's key may sign certificates |
| `test_other_group_refused` | reject | PASS | the cert's `group` must equal our `GROUP` |
| `test_wrong_name_refused` | reject | PASS | the cert name must match the expected peer |
| `test_expired_refused` | reject | PASS | expiry is enforced |
| `test_changed_field_breaks_signature` | reject | PASS | any tampered field invalidates the signature |
| `test_malformed_refused` | reject | PASS | missing/garbage fields are rejected, not crashed on |

## Secure channel (M1)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_keys_differ_per_direction` | two different AES keys | PASS | HKDF derives separate member→server and server→member keys |
| `test_round_trip_and_counter_in_nonce` | decrypt works; nonce carries the counter | PASS | AES-256-GCM framing with a monotonic counter nonce |
| `test_changed_frame_rejected` | reject | PASS | GCM auth tag catches any tampering |
| `test_replayed_frame_rejected` | reject | PASS | a repeated counter is refused (replay protection) |
| `test_skipped_frame_rejected` | reject | PASS | counters must be strictly consecutive |
| `test_secure_handshake_gives_working_channel` | channel established | PASS | signed ECDH handshake then encrypted frames |
| `test_server_signed_with_wrong_key_rejected_by_member` | reject | PASS | member checks the server's handshake signature |
| `test_unsigned_server_rejected_by_secure_member` | reject | PASS | the secure member refuses a missing signature (this is what stops A1) |
| `test_member_cert_other_group_rejected` | reject | PASS | the server checks the member's certificate group |

## Login (M1)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_parameters` | group `p,q,g` are correct | PASS | RFC 3526 group 14, `q=(p-1)/2`, `g=4` |
| `test_group_element_check` | only valid group elements accepted | PASS | `1<u<p` and `u^q=1` |
| `test_honest_login_accepted` (interactive) | accept | PASS | correct proof of knowledge of `x_M` |
| `test_wrong_secret_rejected` | reject | PASS | a wrong secret fails `g^z = R·X_M^e` |
| `test_transcript_can_be_simulated_without_secret` | simulatable | PASS | zero-knowledge: a transcript reveals nothing about `x_M` |
| `test_challenge_sizes` | challenge is 128-bit | PASS | challenge space is large enough |
| `test_answer_to_another_challenge_rejected` | reject | PASS | the response is bound to its own challenge |
| `test_changed_R_rejected` | reject | PASS | tampering `R` breaks the check |
| `test_R_or_X_outside_the_group_rejected` | reject | PASS | inputs must be valid group elements |
| `test_z_out_of_range_rejected` | reject | PASS | `z` must be in `[0,q)` |
| `test_reused_k_reveals_the_secret` | secret recoverable | PASS | demonstrates why `k` must be fresh each login |
| `test_honest_login_accepted` (non-interactive) | accept | PASS | `e=H("login",name,X_M,R,N)` verifies |
| `test_replay_with_new_nonce_fails` | reject | PASS | an old `(R,z)` fails once `N` changes (this is what stops A4) |
| `test_replay_works_without_nonce_weakness` | replay succeeds | PASS | shows the `no-nonce` weakness A4 exploits |
| `test_name_is_bound` | reject other name | PASS | the name is inside the hashed challenge |

## Signed requests (M1)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_valid_request_accepted` | accept | PASS | correctly signed request with a fresh seq |
| `test_changed_amount_rejected` | reject | PASS | the body is signed |
| `test_changed_op_or_seq_rejected` | reject | PASS | op and seq are signed |
| `test_other_member_name_rejected` | reject | PASS | the name is bound to the signature |
| `test_replay_rejected` | reject | PASS | seq must strictly increase |
| `test_signed_by_other_key_rejected` | reject | PASS | only the member's own key is accepted |
| `test_reserved_op_and_malformed_rejected` | reject | PASS | reserved ops and malformed requests are refused |

## Signed complaints (M2)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_valid_complaint_accepted_and_not_in_ledger` | accept, kept out of the ledger | PASS | a bad-share complaint is recorded separately |
| `test_tampered_complaint_rejected` | reject | PASS | the complaint is signed |
| `test_unsigned_complaint_rejected` | reject | PASS | a signature is required |
| `test_other_name_or_group_rejected` | reject | PASS | name and group are bound |
| `test_replayed_complaint_rejected` | reject | PASS | same seq rule as requests |
| `test_complaint_cannot_be_turned_into_a_ledger_request` | reject | PASS | a complaint can't be replayed as a spend |

## Shamir + Feldman sharing (M2)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_degree_and_count` | `n` shares, degree `t-1` | PASS | correct polynomial parameters |
| `test_every_share_verifies` | all shares pass `g^{s_i}=prod C_j^{i^j}` | PASS | Feldman commitments verify each share |
| `test_bad_share_rejected` | reject | PASS | a wrong share fails verification (A6 defence) |
| `test_any_t_shares_recover_secret` | recover `s` | PASS | Lagrange over any threshold subset |
| `test_commitment_zero_is_public_key` | `C_0 = h = g^s` | PASS | the zero commitment is the treasury public key |

## Verifiable opening (M2)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_open_with_three_members` | vault opens | PASS | `t=3` valid decryption shares recover `m` |
| `test_cheating_share_proof_fails` | reject | PASS | a forged share `d_3·g` fails its Chaum-Pedersen proof (A5 defence) |
| `test_cheating_breaks_result_without_proof` | wrong result | PASS | shows the damage when `no-proof` skips the check |
| `test_no_proof_rejected_in_secure_mode` | reject | PASS | the secure server requires the proof |

## Voting — ballots and tally (M3)

| Test | Expected | Result | Explanation |
|---|---|---|---|
| `test_only_zero_or_one` | reject `v∉{0,1}` | PASS | `encrypt_vote` refuses out-of-range votes |
| `test_ballot_decrypts_to_g_v` | `c2/c1^s = g^v` | PASS | ElGamal ballot is correct |
| `test_tally_from_value` | `g^T → T` by small search | PASS | the total is read back from `g^{Σv}` |
| `test_good_ballot_accepted` | accept | PASS | a correctly signed ballot passes |
| `test_a7_c2_times_g_adds_a_yes` | total off by one | PASS | shows the A7 attack on unsigned ballots |
| `test_a7_changed_c2_rejected` | reject | PASS | `c2·g` fails the ballot signature (A7 defence) |
| `test_other_vote_number_rejected` | reject | PASS | a ballot must name the current vote `k` |
| `test_forged_name_rejected` | reject | PASS | the voter name is signed |
| `test_missing_signature_rejected` | reject | PASS | a signature is required on every ballot |
| `test_yes_and_no_both_verify` | accept both | PASS | the OR range proof accepts honest `0` and `1` |
| `test_vote_outside_0_1_rejected` | reject | PASS | `v=3` fails the range proof (range-proof bonus) |
| `test_proof_bound_to_name_and_number` | reject | PASS | the proof is bound to voter and vote number |
| `test_proof_bound_to_ballot` | reject | PASS | the proof is bound to `(c1,c2)` |
| `test_tampered_proof_rejected` | reject | PASS | any change to the proof fails |
| `test_both_branches_look_alike` | indistinguishable | PASS | real and fake OR branches are symmetric (privacy) |
| `test_counts_yes_votes` | correct total | PASS | end-to-end: encrypt → aggregate → threshold-decrypt → count |
| `test_same_total_any_subset` | same total | PASS | any `t`-sized subset of members gives the same tally |
| `test_all_no_votes` | total 0 | PASS | an all-`no` vote tallies to zero |
