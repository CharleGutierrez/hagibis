#!/usr/bin/env python3
"""Real test suite for Differential Privacy and Bonawitz SMPC in federated_privacy.py."""

import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from federated_privacy import (
    EquivocationDetectedError,
    GaussianMechanism,
    InsufficientSharesError,
    InvalidShareError,
    LaplaceMechanism,
    MERSENNE_P,
    MaskedSubmission,
    MeshTelemetrySummary,
    NodeIdentity,
    PrivacyBudgetExhausted,
    RdpPrivacyAccountant,
    SignatureVerificationError,
    SmpcParticipantState,
    SmpcRoundConfig,
    SmpcRoundCoordinator,
    calibrate_gaussian_sigma,
    calibrate_laplace_scale,
    decode_fixed_point_vec,
    encode_fixed_point_vec,
    gf_add,
    gf_inv,
    gf_mul,
    gf_sub,
    l2_clip,
    l2_norm,
    privatize_telemetry_and_weights_for_mesh,
    shamir_reconstruct,
    shamir_reconstruct_seed32,
    shamir_split,
    shamir_split_seed32,
)


class TestDifferentialPrivacyAndRdp(unittest.TestCase):
    def test_l2_clipping_and_calibration(self) -> None:
        raw = [3.0, 4.0, 12.0]  # norm = 13.0
        clipped = l2_clip(raw, 5.0)
        self.assertAlmostEqual(l2_norm(clipped), 5.0, places=9)
        small = [1.0, 2.0]
        self.assertEqual(l2_clip(small, 5.0), small)

        sigma = calibrate_gaussian_sigma(1.0, 1.0, 1e-5)
        self.assertGreater(sigma, 4.0)
        scale_b = calibrate_laplace_scale(2.0, 0.5)
        self.assertAlmostEqual(scale_b, 4.0, places=9)

    def test_rdp_accountant_tracks_and_enforces_budget(self) -> None:
        accountant = RdpPrivacyAccountant(max_epsilon=1.2, target_delta=1e-5)
        mech = GaussianMechanism.from_sigma(max_l2_norm=1.0, sigma=6.0, delta=1e-5)
        vec = [3.0, 4.0, 5.0, 6.0]

        _, eps1 = mech.perturb_and_account(vec, accountant)
        self.assertGreater(eps1, 0.0)
        self.assertLessEqual(eps1, 1.2)

        # Repeatedly exhaust budget until PrivacyBudgetExhausted fires
        exhausted = False
        for _ in range(50):
            try:
                mech.perturb_and_account(vec, accountant)
            except PrivacyBudgetExhausted:
                exhausted = True
                break
        self.assertTrue(exhausted, "RDP accountant must reject rounds exceeding max_epsilon")

    def test_laplace_mechanism_and_mesh_bundle(self) -> None:
        lap = LaplaceMechanism.create(max_l1_norm=2.0, epsilon=1.0)
        acc = RdpPrivacyAccountant(max_epsilon=5.0, target_delta=1e-5)
        perturbed, eps = lap.perturb_and_account([1.5, -1.5, 0.25], acc)
        self.assertEqual(len(perturbed), 3)
        self.assertGreater(eps, 0.0)

        ident = NodeIdentity.generate()
        summary = MeshTelemetrySummary(
            node_id="edge-node-01",
            peer_id=ident.peer_id_string(),
            cpu_cores=8.0,
            free_ram_mb=4096.0,
            thermal_c=52.5,
            current_load=0.42,
            active_tasks=4.0,
            lancedb_record_count=1200.0,
            raft_commit_index=88.0,
            events_pushed=410.0,
            events_received=395.0,
            speedup_ratio=14.2,
            local_weights=[0.25, -0.5, 0.75, -0.125],
        )
        mech = GaussianMechanism.from_sigma(max_l2_norm=2.0, sigma=5.0, delta=1e-5)
        bundle = privatize_telemetry_and_weights_for_mesh(ident, summary, mech, acc)
        bundle.verify_signature(ident.public_key_protobuf())
        self.assertLessEqual(bundle.clipped_l2_norm, 2.0 + 1e-9)
        self.assertEqual(len(bundle.dp_vector), len(summary.to_feature_vector()))

        tampered = bytearray(bundle.ed25519_signature)
        tampered[0] ^= 0xFF
        bundle.ed25519_signature = bytes(tampered)
        with self.assertRaises(SignatureVerificationError):
            bundle.verify_signature(ident.public_key_protobuf())


class TestFiniteFieldShamirAndSmpc(unittest.TestCase):
    def test_gf_field_and_fixed_point_roundtrip(self) -> None:
        a = 12345678901234567
        b = 9876543210987654
        self.assertEqual(gf_sub(gf_add(a, b), b), a)
        inv_a = gf_inv(a)
        self.assertEqual(gf_mul(a, inv_a), 1)
        self.assertEqual(gf_mul(a, MERSENNE_P - 1), MERSENNE_P - a)

        vals = [-12.345678, 0.0, 42.125, -0.000001, 9999.999999]
        encoded = encode_fixed_point_vec(vals)
        decoded = decode_fixed_point_vec(encoded)
        for orig, rec in zip(vals, decoded):
            self.assertAlmostEqual(orig, rec, places=5)

    def test_shamir_threshold_and_tamper_detection(self) -> None:
        secret = 4242424242424242
        shares = shamir_split(secret, threshold=3, peers=["n1", "n2", "n3", "n4", "n5"])
        self.assertEqual(shamir_reconstruct([shares[0], shares[2], shares[4]]), secret)
        self.assertEqual(shamir_reconstruct(shares), secret)

        with self.assertRaises(InsufficientSharesError):
            shamir_reconstruct(shares[:2])

        bad_shares = list(shares[:4])
        bad_shares[3] = type(bad_shares[3])(
            x=bad_shares[3].x,
            y=gf_add(bad_shares[3].y, 1),
            threshold=bad_shares[3].threshold,
            peer_id=bad_shares[3].peer_id,
        )
        with self.assertRaises(InvalidShareError):
            shamir_reconstruct(bad_shares)

        seed = os.urandom(32)
        seed_shares = shamir_split_seed32(seed, threshold=3, peer_ids=["n1", "n2", "n3", "n4", "n5"])
        self.assertEqual(shamir_reconstruct_seed32([seed_shares[1], seed_shares[3], seed_shares[4]]), seed)

    def _setup_round(self, node_ids, vector_dim=6, threshold=3, round_id="smpc-round-1"):
        cfg = SmpcRoundConfig(
            round_id=round_id,
            vector_dim=vector_dim,
            threshold=threshold,
            participants=node_ids,
        )
        identities = {nid: NodeIdentity.generate() for nid in node_ids}
        states = {nid: SmpcParticipantState(nid, identities[nid], cfg) for nid in node_ids}
        coord = SmpcRoundCoordinator(cfg)
        for nid, ident in identities.items():
            pk = ident.public_key_protobuf()
            coord.register_peer_pubkey(nid, pk)
            for peer_nid, st in states.items():
                if peer_nid != nid:
                    st.register_peer_pubkey(nid, pk)

        dists = {nid: st.generate_round_keys() for nid, st in states.items()}
        for nid, dist in dists.items():
            for offer in dist.pairwise_offers:
                states[offer.to_node].receive_pairwise_offer(offer)
            for env in dist.self_share_envelopes:
                if env.recipient_node != nid:
                    states[env.recipient_node].receive_seed_share(env)
            for env in dist.pairwise_share_envelopes:
                if env.recipient_node != nid:
                    states[env.recipient_node].receive_seed_share(env)

        return cfg, identities, states, coord

    def test_smpc_four_nodes_honest_and_binary_wire_roundtrip(self) -> None:
        node_ids = ["node-a", "node-b", "node-c", "node-d"]
        _, _, states, coord = self._setup_round(node_ids, vector_dim=4, threshold=3)
        vectors = {
            "node-a": [1.25, -2.5, 3.75, 0.5],
            "node-b": [-0.25, 4.5, -1.75, 1.5],
            "node-c": [2.0, 1.0, 0.0, -3.0],
            "node-d": [0.5, -1.0, 2.0, 4.0],
        }
        expected_sum = [sum(vectors[n][k] for n in node_ids) for k in range(4)]

        for nid in node_ids:
            sub = states[nid].submit_dp_perturbed_vector(vectors[nid], dp_epsilon_spent=0.4, dp_delta=1e-5)
            wire = sub.to_binary()
            self.assertEqual(wire[:4], b"HGBP")
            decoded = MaskedSubmission.from_binary(wire)
            coord.submit_masked_vector(decoded)

        active = coord.active_submitters()
        self.assertEqual(len(active), 4)
        for nid in active:
            coord.submit_unmask_shares(states[nid].generate_unmask_shares(active))

        res = coord.finalize_aggregate()
        self.assertEqual(res.active_participants, sorted(node_ids))
        self.assertEqual(res.dropped_participants, [])
        for k in range(4):
            self.assertAlmostEqual(res.aggregate_sum[k], expected_sum[k], places=5)
            self.assertAlmostEqual(res.aggregate_mean[k], expected_sum[k] / 4.0, places=5)

    def test_smpc_dropout_recovery_and_non_equivocation(self) -> None:
        node_ids = ["node-1", "node-2", "node-3", "node-4"]
        _, _, states, coord = self._setup_round(
            node_ids, vector_dim=5, threshold=3, round_id="smpc-dropout-round"
        )
        vectors = {
            "node-1": [1.0, 2.0, 3.0, 4.0, 5.0],
            "node-2": [2.0, 3.0, 4.0, 5.0, 6.0],
            "node-3": [3.0, 4.0, 5.0, 6.0, 7.0],
            "node-4": [100.0, 100.0, 100.0, 100.0, 100.0],  # drops out before submitting!
        }
        surviving = ["node-1", "node-2", "node-3"]
        for nid in surviving:
            coord.submit_masked_vector(states[nid].submit_dp_perturbed_vector(vectors[nid]))

        active = coord.active_submitters()
        self.assertEqual(active, surviving)
        for nid in surviving:
            coord.submit_unmask_shares(states[nid].generate_unmask_shares(active))

        res = coord.finalize_aggregate()
        self.assertEqual(res.dropped_participants, ["node-4"])
        expected_sum = [sum(vectors[n][k] for n in surviving) for k in range(5)]
        for k in range(5):
            self.assertAlmostEqual(res.aggregate_sum[k], expected_sum[k], places=5)

        # Equivocation check: asking node-1 to now treat node-4 as active must raise
        with self.assertRaises(EquivocationDetectedError):
            states["node-1"].generate_unmask_shares(["node-1", "node-2", "node-3", "node-4"])


if __name__ == "__main__":
    unittest.main()
