Environment: Intel64 Family 6 Model 158 Stepping 9, GenuineIntel | Windows-11-10.0.22621-SP0 | Python 3.13.5

### crypto

| Operation | median ms | p95 ms | n |
|---|---|---|---|
| x25519_dh | 0.0583 | 0.0996 | 300 |
| ed25519_verify | 0.3968 | 0.672 | 300 |
| mlkem768_keygen | 0.4686 | 1.4791 | 300 |
| mlkem768_encap | 0.1823 | 0.2786 | 300 |
| mlkem768_decap | 0.1657 | 0.1839 | 300 |
| x3dh_initiate_classic | 0.4514 | 0.7484 | 300 |
| pqxdh_initiate | 0.9733 | 1.6789 | 300 |
| pqxdh_respond | 0.3027 | 0.5364 | 300 |
| ratchet_encrypt_100B | 0.0874 | 0.2499 | 300 |
| ratchet_round_trip_with_dh_steps | 1.0038 | 2.028 | 300 |

### limiter

| Operation | median ms | p95 ms | n |
|---|---|---|---|
| limiter_check | 0.0055 | 0.0083 | 300 |
| bundle_fetch_http_limiter_off | 10.3009 | 14.9797 | 300 |
| bundle_fetch_http_limiter_on | 10.0597 | 18.0587 | 300 |

### keystore

| Operation | median ms | p95 ms | n |
|---|---|---|---|
| state_payload_B | 101567 B | | |
| seal_state_aesgcm | 1.4077 | 2.4678 | 100 |
| open_state_dpapi (unwrap DEK + decrypt) | 1.7463 | 2.7865 | 100 |
| wrap_dek_dpapi | 0.4522 | 0.7554 | 100 |
| open_state_tpm (unwrap DEK + decrypt) | 822.8374 | 867.601 | 20 |
| wrap_dek_tpm | 8.2045 | 8.7195 | 20 |

### sizes

| Item | Bytes |
|---|---|
| bundle_classic_x3dh_B | 208 |
| bundle_ours_with_opk_B | 1529 |
| bundle_ours_no_opk_B | 1433 |
| initial_header_classic_B | 121 |
| initial_header_ours_B | 1209 |
| initial_message_ours_empty_text_B | 1265 |
| per_message_overhead_B | 56 |
| refill_upload_json_B | 100073 |
| server_storage_per_device_B | 73408 |
| client_state_json_B (100 OPK, 50 PQ OPK, 10 sessions) | 106475 |

### per-target OPK budget sweep

| OPK budget / h | leak lift (online 3x/day) | leak lift (online 1x/day) | degraded @ 10/day | degraded @ 50/day | degraded @ 200/day |
|---|---|---|---|---|---|
| 1 | 1.03 | 1.02 | 0% | 0% | 74% |
| 2 | 1.01 | 1.01 | 0% | 0% | 62% |
| 5 | 1.0 | 1.29 | 0% | 0% | 26% |
| 10 | 1.03 | 2.62 | 0% | 0% | 0% |
| 30 | 1.98 | 5.97 | 0% | 0% | 0% |