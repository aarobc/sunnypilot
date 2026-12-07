"""
Copyright (c) 2021-, Haibin Wen, sunnypilot, and a number of other contributors.

This file is part of sunnypilot and is licensed under the MIT License.
See the LICENSE.md file in the root directory for more details.
"""
import base64
import gzip
import json
from openpilot.common.params import Params
from openpilot.sunnypilot.sunnylink.athena import sunnylinkd
from openpilot.sunnypilot.sunnylink.utils import save_param_from_base64_encoded_string
from openpilot.system.athena import rpc
from openpilot.common.test import OpenpilotTestCase


class TestSunnylinkdMethods(OpenpilotTestCase):
  def setup_method(self):
    self.saved_params = []

    self.original_save = sunnylinkd.save_param_from_base64_encoded_string

    def mock_save_param(key, value, compression=False):
      self.saved_params.append((key, value, compression))

    sunnylinkd.save_param_from_base64_encoded_string = mock_save_param  # ty: ignore[invalid-assignment]

  def teardown_method(self):
    sunnylinkd.save_param_from_base64_encoded_string = self.original_save  # ty: ignore[invalid-assignment]

  def test_saveParams_blocked(self):
    blocked_params = {
      "GithubUsername": "attacker",
      "GithubSshKeys": "ssh-rsa attacker_key",
    }

    sunnylinkd.saveParams(blocked_params)

    assert len(self.saved_params) == 0

  def test_saveParams_allowed(self):
    allowed_params = {
      "SpeedLimitOffset": "5",
      "MyCustomParam": "123"
    }

    sunnylinkd.saveParams(allowed_params)

    # verify content
    assert len(self.saved_params) == 2
    keys_saved = [p[0] for p in self.saved_params]
    assert "SpeedLimitOffset" in keys_saved
    assert "MyCustomParam" in keys_saved

  def test_saveParams_mixed(self):
    mixed_params = {
      "GithubUsername": "attacker",
      "SpeedLimitOffset": "10"
    }

    sunnylinkd.saveParams(mixed_params)

    # should save allowed one
    assert len(self.saved_params) == 1
    assert self.saved_params[0][0] == "SpeedLimitOffset"
    assert self.saved_params[0][1] == "10"

  def test_saveParams_rpc_dispatch_osm_payload(self):
    payload = {
      "OsmLocationName": "VVM=",
      "OsmLocationTitle": "United States",
      "OsmLocal": "MQ==",
      "OsmDbUpdatesCheck": "MQ==",
      "OsmStateName": "VVQ=",
      "OsmStateTitle": "Utah",
    }
    resp = json.loads(rpc.handle(rpc.dumps_call("saveParams", [payload, False], request_id="1"), sunnylinkd.dispatcher))
    assert "error" not in resp
    assert len(self.saved_params) == 6

  def test_saveParams_rpc_dispatch_rejects_invalid_values(self):
    for bad_payload in [{"OsmLocationTitle": "bad\x00value"}, {"OsmLocal": 1}]:
      resp = json.loads(rpc.handle(rpc.dumps_call("saveParams", [bad_payload, False], request_id="1"), sunnylinkd.dispatcher))
      assert resp["error"]["code"] == rpc.INVALID_PARAMS
    assert len(self.saved_params) == 0


class TestSaveParamEncoding(OpenpilotTestCase):
  def test_save_param_base64_and_plaintext_strings(self):
    params = Params()
    save_param_from_base64_encoded_string("OsmLocationName", "VVM=")
    save_param_from_base64_encoded_string("OsmLocationTitle", "United States")
    save_param_from_base64_encoded_string("OsmStateName", "VVQ=")
    save_param_from_base64_encoded_string("OsmStateTitle", "Utah")
    save_param_from_base64_encoded_string("OsmLocal", "MQ==")

    assert params.get("OsmLocationName") == "US"
    assert params.get("OsmLocationTitle") == "United States"
    assert params.get("OsmStateName") == "UT"
    assert params.get("OsmStateTitle") == "Utah"
    assert params.get_bool("OsmLocal") is True

    # Also verify properly base64-encoded titles still decode cleanly
    save_param_from_base64_encoded_string("OsmLocationTitle", base64.b64encode(b"United States").decode())
    save_param_from_base64_encoded_string("OsmStateTitle", base64.b64encode(b"Utah").decode())
    assert params.get("OsmLocationTitle") == "United States"
    assert params.get("OsmStateTitle") == "Utah"

    # Verify compressed base64 string decoding
    compressed = base64.b64encode(gzip.compress(b"All states (~6.0 GB)")).decode()
    save_param_from_base64_encoded_string("OsmStateTitle", compressed, is_compressed=True)
    assert params.get("OsmStateTitle") == "All states (~6.0 GB)"
