"""Offline regression tests for the vendored SecureMessage channel.

Use the real protobuf encoders and cryptography primitives; no discovery,
zeroconf, sockets, devices or handshake services are needed.
"""

from contextlib import redirect_stderr
from io import StringIO
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from quickshare import crypto, debug
from quickshare.proto import device_to_device_messages_pb2 as d2d_pb2
from quickshare.proto import securegcm_pb2 as gcm_pb2
from quickshare.proto import securemessage_pb2 as sm_pb2
from quickshare.secure_frame import SecureChannel, SecureFrameError


class SecureChannelTests(unittest.TestCase):
    def setUp(self):
        # Synthetic, direction-specific session keys, never real credentials.
        forward_enc = bytes(range(32))
        reverse_enc = bytes(range(32, 64))
        forward_mac = bytes(range(64, 96))
        reverse_mac = bytes(range(96, 128))
        self.sender = SecureChannel(
            encrypt_key=forward_enc,
            decrypt_key=reverse_enc,
            send_hmac_key=forward_mac,
            recv_hmac_key=reverse_mac,
        )
        self.receiver = SecureChannel(
            encrypt_key=reverse_enc,
            decrypt_key=forward_enc,
            send_hmac_key=reverse_mac,
            recv_hmac_key=forward_mac,
        )

    def _valid_parts(self):
        frame = self.sender.encrypt(b"payload")
        envelope = sm_pb2.SecureMessage.FromString(frame)
        contents = sm_pb2.HeaderAndBody.FromString(envelope.header_and_body)
        return frame, contents

    def _signed(self, header_and_body):
        return sm_pb2.SecureMessage(
            header_and_body=header_and_body,
            signature=crypto.hmac_sha256(
                self.sender.send_hmac_key, header_and_body,
            ),
        ).SerializeToString()

    def _assert_rejected_without_advancing(self, invalid, valid):
        before = self.receiver.recv_seq
        with self.assertRaises(SecureFrameError):
            self.receiver.decrypt(invalid)
        self.assertEqual(self.receiver.recv_seq, before)
        self.assertEqual(self.receiver.decrypt(valid), b"payload")
        self.assertEqual(self.receiver.recv_seq, before + 1)

    def test_bad_mac_never_logs_session_keys(self):
        valid, _ = self._valid_parts()
        envelope = sm_pb2.SecureMessage.FromString(valid)
        signature = envelope.signature
        envelope.signature = bytes([signature[0] ^ 1]) + signature[1:]
        previous_level = (
            debug.TRACE if debug.enabled(debug.TRACE)
            else debug.BASIC if debug.enabled(debug.BASIC) else debug.OFF
        )
        output = StringIO()
        try:
            debug.set_level(debug.TRACE)
            with redirect_stderr(output):
                self._assert_rejected_without_advancing(
                    envelope.SerializeToString(), valid,
                )
        finally:
            debug.set_level(previous_level)
        for key in (
            self.receiver.recv_hmac_key, self.receiver.send_hmac_key,
            self.receiver.encrypt_key, self.receiver.decrypt_key,
        ):
            self.assertFalse(key.hex() in output.getvalue(), "Session key was logged")

    def test_rejects_unprovided_associated_data(self):
        valid, contents = self._valid_parts()
        contents.header.associated_data_length = 1
        self._assert_rejected_without_advancing(
            self._signed(contents.SerializeToString()), valid,
        )

    def test_rejects_invalid_aes_ciphertext(self):
        for case in ("empty", "short", "non_aligned", "invalid_padding"):
            with self.subTest(case=case):
                valid, contents = self._valid_parts()
                if case == "invalid_padding":
                    # Raw CBC encryption (no padding helper): final 0x00 is not
                    # legal PKCS#7 padding, regardless of the random IV.
                    encryptor = Cipher(
                        algorithms.AES(self.sender.encrypt_key),
                        modes.CBC(contents.header.iv),
                    ).encryptor()
                    contents.body = encryptor.update(b"\x00" * 16) + encryptor.finalize()
                else:
                    size = {"empty": 0, "short": 1, "non_aligned": 17}[case]
                    contents.body = b"\x00" * size
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializeToString()), valid,
                )

    def test_rejects_missing_or_malformed_iv(self):
        for size in (None, 0, 1, 15, 17, 32):
            with self.subTest(iv_size=size):
                valid, contents = self._valid_parts()
                if size is None:
                    contents.header.ClearField("iv")
                else:
                    contents.header.iv = b"\x00" * size
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializeToString()), valid,
                )

    def test_rejects_malformed_protobuf_at_every_layer(self):
        for layer in ("envelope", "header_and_body", "metadata", "plaintext"):
            with self.subTest(layer=layer):
                valid, contents = self._valid_parts()
                if layer == "envelope":
                    invalid = b"\x80"
                elif layer == "header_and_body":
                    invalid = self._signed(b"\x80")
                else:
                    if layer == "metadata":
                        contents.header.public_metadata = b"\x80"
                    else:
                        contents.body = crypto.aes_cbc_encrypt(
                            self.sender.encrypt_key, contents.header.iv, b"\x80",
                        )
                    invalid = self._signed(contents.SerializeToString())
                self._assert_rejected_without_advancing(invalid, valid)

    def test_rejects_invalid_metadata(self):
        for label, metadata in (
            ("absent", None),
            ("empty", b""),
            ("missing_type", gcm_pb2.GcmMetadata(version=1).SerializePartialToString()),
            ("wrong_type", gcm_pb2.GcmMetadata(type=gcm_pb2.TICKLE, version=1).SerializeToString()),
            ("missing_version", gcm_pb2.GcmMetadata(type=gcm_pb2.DEVICE_TO_DEVICE_MESSAGE).SerializeToString()),
            ("wrong_version", gcm_pb2.GcmMetadata(type=gcm_pb2.DEVICE_TO_DEVICE_MESSAGE, version=2).SerializeToString()),
        ):
            with self.subTest(case=label):
                valid, contents = self._valid_parts()
                if metadata is None:
                    contents.header.ClearField("public_metadata")
                else:
                    contents.header.public_metadata = metadata
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializeToString()), valid,
                )

    def test_rejects_unsupported_schemes(self):
        for field, scheme in (
            ("signature_scheme", sm_pb2.ECDSA_P256_SHA256),
            ("encryption_scheme", sm_pb2.NONE),
        ):
            with self.subTest(field=field):
                valid, contents = self._valid_parts()
                setattr(contents.header, field, scheme)
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializeToString()), valid,
                )

    def test_rejects_missing_required_header_scheme(self):
        valid, contents = self._valid_parts()
        contents.header.ClearField("signature_scheme")
        self.assertFalse(contents.IsInitialized())
        self._assert_rejected_without_advancing(
            self._signed(contents.SerializePartialToString()), valid,
        )

    def test_rejects_inner_message_with_missing_payload(self):
        valid, contents = self._valid_parts()
        inner = d2d_pb2.DeviceToDeviceMessage(sequence_number=1)
        self.assertFalse(inner.HasField("message"))
        contents.body = crypto.aes_cbc_encrypt(
            self.sender.encrypt_key, contents.header.iv, inner.SerializeToString(),
        )
        self._assert_rejected_without_advancing(
            self._signed(contents.SerializeToString()), valid,
        )

    def test_failed_encryption_does_not_consume_send_sequence(self):
        original_key = self.sender.encrypt_key
        try:
            self.sender.encrypt_key = b"\x00"  # real AES key-length failure
            with self.assertRaises(ValueError):
                self.sender.encrypt(b"payload")
        finally:
            self.sender.encrypt_key = original_key
        self.assertEqual(self.sender.server_seq, 0)
        self.assertEqual(self.receiver.decrypt(self.sender.encrypt(b"payload")), b"payload")
        self.assertEqual(self.sender.server_seq, 1)

    def test_authenticates_before_parsing_or_decrypting_body(self):
        for case in ("malformed_proto", "invalid_ciphertext"):
            with self.subTest(case=case):
                valid, contents = self._valid_parts()
                contents.body = b"\x00"
                raw = b"\x80" if case == "malformed_proto" else contents.SerializeToString()
                envelope = sm_pb2.SecureMessage(
                    header_and_body=raw, signature=b"\x00" * 32,
                )
                self.assertFalse(crypto.hmac_verify(
                    self.receiver.recv_hmac_key, raw, envelope.signature,
                ))
                before = self.receiver.recv_seq
                with self.assertRaisesRegex(SecureFrameError, "^HMAC verification failed$"):
                    self.receiver.decrypt(envelope.SerializeToString())
                self.assertEqual(self.receiver.recv_seq, before)
                self.assertEqual(self.receiver.decrypt(valid), b"payload")

    def test_later_invalid_payload_does_not_consume_sequence(self):
        self.assertEqual(self.receiver.decrypt(self.sender.encrypt(b"first")), b"first")
        valid, contents = self._valid_parts()
        inner = d2d_pb2.DeviceToDeviceMessage(sequence_number=2)
        self.assertFalse(inner.HasField("message"))
        contents.body = crypto.aes_cbc_encrypt(
            self.sender.encrypt_key, contents.header.iv, inner.SerializeToString(),
        )
        self._assert_rejected_without_advancing(
            self._signed(contents.SerializeToString()), valid,
        )
        self.assertEqual(self.receiver.recv_seq, 2)

    def test_rejects_valid_mac_out_of_order_then_accepts_in_order(self):
        first = self.sender.encrypt(b"first")
        second = self.sender.encrypt(b"second")
        envelope = sm_pb2.SecureMessage.FromString(second)
        self.assertTrue(crypto.hmac_verify(
            self.receiver.recv_hmac_key,
            envelope.header_and_body,
            envelope.signature,
        ))
        with self.assertRaises(SecureFrameError):
            self.receiver.decrypt(second)
        self.assertEqual(self.receiver.recv_seq, 0)
        self.assertEqual(self.receiver.decrypt(first), b"first")
        self.assertEqual(self.receiver.decrypt(second), b"second")
        self.assertEqual(self.receiver.recv_seq, 2)
        for old in (first, second):
            with self.assertRaises(SecureFrameError):
                self.receiver.decrypt(old)
            self.assertEqual(self.receiver.recv_seq, 2)
        self.assertEqual(self.receiver.decrypt(self.sender.encrypt(b"third")), b"third")

    def test_bidirectional_sequences_are_independent(self):
        for expected, payload in enumerate((b"", b"\x00\xffbinary", b"third"), start=1):
            with self.subTest(sequence=expected):
                forward = self.sender.encrypt(payload)
                reverse = self.receiver.encrypt(payload[::-1])
                self.assertEqual(self.receiver.decrypt(forward), payload)
                self.assertEqual(self.sender.decrypt(reverse), payload[::-1])
                for channel in (self.sender, self.receiver):
                    self.assertEqual(channel.server_seq, expected)
                    self.assertEqual(channel.recv_seq, expected)

    def test_encrypt_uses_compatible_wire_fields(self):
        frame = self.sender.encrypt(b"")
        envelope = sm_pb2.SecureMessage.FromString(frame)
        self.assertTrue(envelope.IsInitialized())
        self.assertEqual(len(envelope.signature), 32)
        self.assertTrue(crypto.hmac_verify(
            self.sender.send_hmac_key, envelope.header_and_body, envelope.signature,
        ))
        contents = sm_pb2.HeaderAndBody.FromString(envelope.header_and_body)
        self.assertTrue(contents.IsInitialized())
        self.assertEqual(contents.header.signature_scheme, sm_pb2.HMAC_SHA256)
        self.assertEqual(contents.header.encryption_scheme, sm_pb2.AES_256_CBC)
        self.assertEqual(len(contents.header.iv), 16)
        self.assertEqual(contents.header.associated_data_length, 0)
        metadata = gcm_pb2.GcmMetadata.FromString(contents.header.public_metadata)
        self.assertEqual(metadata.type, gcm_pb2.DEVICE_TO_DEVICE_MESSAGE)
        self.assertEqual(metadata.version, 1)
        plaintext = crypto.aes_cbc_decrypt(
            self.sender.encrypt_key, contents.header.iv, contents.body,
        )
        inner = d2d_pb2.DeviceToDeviceMessage.FromString(plaintext)
        self.assertTrue(inner.HasField("message"))
        self.assertTrue(inner.HasField("sequence_number"))
        self.assertEqual(inner.message, b"")
        self.assertEqual(inner.sequence_number, 1)

    def test_authenticates_original_wire_bytes_with_unknown_fields(self):
        _, contents = self._valid_parts()
        # Both encodings are valid protobuf; do not reserialize before HMAC.
        body_first = sm_pb2.HeaderAndBodyInternal(body=contents.body).SerializePartialToString()
        header_last = sm_pb2.HeaderAndBodyInternal(
            header=contents.header.SerializeToString(),
        ).SerializePartialToString()
        raw = body_first + header_last + b"\x78\x01"  # additive unknown field 15
        self.assertNotEqual(raw, sm_pb2.HeaderAndBody.FromString(raw).SerializeToString())
        self.assertEqual(self.receiver.decrypt(self._signed(raw)), b"payload")
        self.assertEqual(self.receiver.recv_seq, 1)

    def test_rejects_tampered_mac(self):
        for size in (0, 1, 31, 32, 33):
            with self.subTest(signature_size=size):
                valid, _ = self._valid_parts()
                envelope = sm_pb2.SecureMessage.FromString(valid)
                envelope.signature = b"\x00" * size
                self.assertFalse(crypto.hmac_verify(
                    self.receiver.recv_hmac_key,
                    envelope.header_and_body,
                    envelope.signature,
                ))
                self._assert_rejected_without_advancing(
                    envelope.SerializeToString(), valid,
                )

    def test_rejects_modified_authenticated_bytes(self):
        valid, contents = self._valid_parts()
        envelope = sm_pb2.SecureMessage.FromString(valid)
        contents.header.iv = bytes([contents.header.iv[0] ^ 1]) + contents.header.iv[1:]
        envelope.header_and_body = contents.SerializeToString()
        self.assertFalse(crypto.hmac_verify(
            self.receiver.recv_hmac_key,
            envelope.header_and_body,
            envelope.signature,
        ))
        self._assert_rejected_without_advancing(envelope.SerializeToString(), valid)

    def test_rejects_missing_envelope_fields(self):
        for field in ("header_and_body", "signature"):
            with self.subTest(field=field):
                valid, _ = self._valid_parts()
                envelope = sm_pb2.SecureMessage.FromString(valid)
                envelope.ClearField(field)
                if field == "header_and_body":
                    envelope.signature = crypto.hmac_sha256(self.sender.send_hmac_key, b"")
                self.assertFalse(envelope.IsInitialized())
                self._assert_rejected_without_advancing(
                    envelope.SerializePartialToString(), valid,
                )

    def test_rejects_missing_header_and_body_fields(self):
        for field in ("header", "body", "encryption_scheme"):
            with self.subTest(field=field):
                valid, contents = self._valid_parts()
                target = contents.header if field == "encryption_scheme" else contents
                target.ClearField(field)
                self.assertFalse(contents.IsInitialized())
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializePartialToString()), valid,
                )

    def test_rejects_unknown_scheme_enum_values(self):
        for field, wire_tag in (
            ("signature_scheme", b"\x08"), ("encryption_scheme", b"\x10"),
        ):
            with self.subTest(field=field):
                valid, contents = self._valid_parts()
                contents.header.ClearField(field)
                contents.header.MergeFromString(wire_tag + b"\x63")  # unknown enum 99
                self.assertFalse(contents.header.HasField(field))
                self._assert_rejected_without_advancing(
                    self._signed(contents.SerializePartialToString()), valid,
                )

    def test_rejects_missing_inner_sequence(self):
        valid, contents = self._valid_parts()
        inner = d2d_pb2.DeviceToDeviceMessage(message=b"payload")
        self.assertFalse(inner.HasField("sequence_number"))
        contents.body = crypto.aes_cbc_encrypt(
            self.sender.encrypt_key, contents.header.iv, inner.SerializeToString(),
        )
        self._assert_rejected_without_advancing(
            self._signed(contents.SerializeToString()), valid,
        )

    def test_rejects_invalid_first_sequence_numbers(self):
        valid, contents = self._valid_parts()
        for sequence in (0, -1, 2, 2147483647, -2147483648):
            with self.subTest(sequence=sequence):
                inner = d2d_pb2.DeviceToDeviceMessage(
                    message=b"payload", sequence_number=sequence,
                )
                contents.body = crypto.aes_cbc_encrypt(
                    self.sender.encrypt_key, contents.header.iv, inner.SerializeToString(),
                )
                with self.assertRaises(SecureFrameError):
                    self.receiver.decrypt(self._signed(contents.SerializeToString()))
                self.assertEqual(self.receiver.recv_seq, 0)
        self.assertEqual(self.receiver.decrypt(valid), b"payload")

    def test_rejects_valid_mac_replay(self):
        frame = self.sender.encrypt(b"first payload")
        envelope = sm_pb2.SecureMessage.FromString(frame)
        self.assertTrue(crypto.hmac_verify(
            self.receiver.recv_hmac_key,
            envelope.header_and_body,
            envelope.signature,
        ))
        self.assertEqual(self.receiver.decrypt(frame), b"first payload")
        with self.assertRaises(SecureFrameError):
            self.receiver.decrypt(frame)
        self.assertEqual(
            self.receiver.decrypt(self.sender.encrypt(b"second payload")),
            b"second payload",
        )


if __name__ == "__main__":
    unittest.main()
