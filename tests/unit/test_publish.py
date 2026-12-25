"""Publishing a run to S3: what is packed, what is refused, what is said."""
import datetime
import hashlib
import os
import zipfile

import boto3
import pytest
import yaml
from botocore.exceptions import ClientError, NoCredentialsError
from conftest import ROOT

from ansible_collections.v1k0d3n.ocp_pqc.plugins.modules import pqc_publish as pub

REPORT_ROLE = ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc/roles/report"
KEY = "pqc-reports/cluster-a/pqc-report-20261224T120000Z.zip"
SECRET = "not-a-real-secret-key-0123456789"


def run_dir(tmp_path, names=("report.html", "findings.json", "SHA256SUMS.txt")):
    folder = tmp_path / "20261224T120000Z"
    folder.mkdir()
    for name in names:
        (folder / name).write_text("content of %s\n" % name)
    return folder


def api_error(code, operation="HeadObject"):
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class FakeS3:
    """Records calls. head_object answers from `objects` or raises `head_error`."""

    def __init__(self, objects=(), head_error=None):
        self.objects = set(objects)
        self.head_error = head_error
        self.puts = []

    def head_object(self, Bucket, Key):
        if self.head_error:
            raise self.head_error
        if (Bucket, Key) not in self.objects:
            raise api_error("404")
        return {}

    def put_object(self, **kwargs):
        kwargs["Body"] = kwargs["Body"].read()
        self.puts.append(kwargs)


# --- what may be packed -----------------------------------------------------

def test_plain_files_in_the_run_folder_pass(tmp_path):
    folder = run_dir(tmp_path)
    pub.check_inputs(str(folder), ["report.html", "SHA256SUMS.txt"], KEY, 0)


@pytest.mark.parametrize("name", ["../secret", "sub/report.html", "/etc/passwd", "", ".hidden", "a b"])
def test_names_with_folders_or_odd_characters_are_refused(tmp_path, name):
    folder = run_dir(tmp_path)
    with pytest.raises(pub.PublishError):
        pub.check_inputs(str(folder), [name], KEY, 0)


def test_a_missing_file_a_folder_and_a_symlink_are_refused(tmp_path):
    folder = run_dir(tmp_path)
    (folder / "sub").mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("must not be packed")
    os.symlink(str(outside), str(folder / "link.txt"))
    for name in ("missing.json", "sub", "link.txt"):
        with pytest.raises(pub.PublishError):
            pub.check_inputs(str(folder), [name], KEY, 0)


def test_no_files_and_a_file_named_twice_are_refused(tmp_path):
    folder = run_dir(tmp_path)
    for files in ([], ["report.html", "report.html"]):
        with pytest.raises(pub.PublishError):
            pub.check_inputs(str(folder), files, KEY, 0)


@pytest.mark.parametrize("key", ["", "/abs.zip", "a//b.zip", "a/../b.zip", "a/./b.zip", "a b.zip", "a?b.zip", "../b.zip"])
def test_odd_keys_are_refused(tmp_path, key):
    folder = run_dir(tmp_path)
    with pytest.raises(pub.PublishError):
        pub.check_inputs(str(folder), ["report.html"], key, 0)


@pytest.mark.parametrize("seconds", [-1, pub.MAX_LINK_SECONDS + 1])
def test_a_link_lifetime_outside_what_s3_allows_is_refused(tmp_path, seconds):
    folder = run_dir(tmp_path)
    with pytest.raises(pub.PublishError):
        pub.check_inputs(str(folder), ["report.html"], KEY, seconds)


# --- the ZIP ----------------------------------------------------------------

def test_the_zip_holds_exactly_the_named_files_under_the_run_folder(tmp_path):
    folder = run_dir(tmp_path, names=("report.html", "findings.json", "SHA256SUMS.txt", "not-named.txt"))
    dest = tmp_path / "out.zip"
    sha256, size = pub.build_zip(str(folder), ["report.html", "SHA256SUMS.txt", "findings.json"], str(dest))
    with zipfile.ZipFile(dest) as archive:
        assert archive.namelist() == ["20261224T120000Z/SHA256SUMS.txt", "20261224T120000Z/findings.json",
                                      "20261224T120000Z/report.html"]
        assert archive.read("20261224T120000Z/report.html") == b"content of report.html\n"
    assert sha256 == hashlib.sha256(dest.read_bytes()).hexdigest()
    assert size == dest.stat().st_size


# --- the upload -------------------------------------------------------------

def test_a_new_key_is_uploaded_with_its_hash(tmp_path):
    path = tmp_path / "x.zip"
    path.write_bytes(b"zip bytes")
    client = FakeS3()
    pub.upload(client, "bucket", KEY, str(path), "abc123")
    assert len(client.puts) == 1
    put = client.puts[0]
    assert (put["Bucket"], put["Key"], put["Body"]) == ("bucket", KEY, b"zip bytes")
    assert put["Metadata"] == {"sha256": "abc123"}
    assert put["ContentType"] == "application/zip"


def test_an_existing_key_is_never_replaced(tmp_path):
    path = tmp_path / "x.zip"
    path.write_bytes(b"zip bytes")
    client = FakeS3(objects=[("bucket", KEY)])
    with pytest.raises(pub.PublishError, match="already exists"):
        pub.upload(client, "bucket", KEY, str(path), "abc123")
    assert client.puts == []


def test_when_the_service_refuses_the_existence_check_nothing_is_uploaded(tmp_path):
    path = tmp_path / "x.zip"
    path.write_bytes(b"zip bytes")
    client = FakeS3(head_error=api_error("403"))
    with pytest.raises(ClientError):
        pub.upload(client, "bucket", KEY, str(path), "abc123")
    assert client.puts == []


# --- the link ---------------------------------------------------------------

def signer(endpoint="https://s3.example.com"):
    os.environ.pop("AWS_PROFILE", None)
    return boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id="AKIDEXAMPLE",
                        aws_secret_access_key=SECRET, config=pub.Config(signature_version="s3v4",
                                                                       s3={"addressing_style": "path"}))


def test_the_link_is_signed_for_the_named_address_and_lifetime_and_holds_no_secret():
    now = datetime.datetime(2026, 12, 24, 12, 0, 0, tzinfo=datetime.timezone.utc)
    url, expires = pub.link(signer(), "bucket", KEY, 3600, now=now)
    assert url.startswith("https://s3.example.com/bucket/" + KEY + "?")
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in url and "X-Amz-Expires=3600" in url and "X-Amz-Signature=" in url
    assert SECRET not in url
    assert expires == "2026-12-24T13:00:00Z"


def test_other_services_than_aws_get_path_style_addresses(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", SECRET)
    client = pub.make_client("https://s3.example.com", "us-east-1", None)
    url = client.generate_presigned_url("get_object", Params={"Bucket": "bucket", "Key": "k.zip"}, ExpiresIn=60)
    assert url.startswith("https://s3.example.com/bucket/k.zip?")


# --- what the user is told --------------------------------------------------

def test_errors_are_one_sentence_and_name_the_cause():
    assert "No S3 keys were found" in pub.explain(NoCredentialsError())
    assert "refused the keys or the action (AccessDenied)" in pub.explain(api_error("AccessDenied", "PutObject"))
    assert "refused the keys or the action (InvalidAccessKeyId)" in pub.explain(api_error("InvalidAccessKeyId"))
    assert "bucket does not exist" in pub.explain(api_error("NoSuchBucket", "PutObject"))
    tls = Exception("SSL validation failed ... [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    assert "could not be verified" in pub.explain(tls) and "ca_file" in pub.explain(tls)


def test_the_missing_keys_message_names_the_aap_credential():
    assert "Amazon Web Services credential" in pub.explain(NoCredentialsError())


def test_the_module_has_no_option_for_keys_and_no_way_to_turn_verification_off():
    spec = yaml.safe_load(pub.DOCUMENTATION)["options"]
    assert not [name for name in spec if any(word in name for word in ("secret", "access_key", "token", "password"))]
    assert "validate_certs" not in spec and "verify" not in spec


# --- off unless asked -------------------------------------------------------

def test_publishing_is_off_by_default_everywhere():
    settings = yaml.safe_load((ROOT / "config/settings.yml").read_text())
    defaults = yaml.safe_load((REPORT_ROLE / "defaults/main.yml").read_text())
    for source in (settings, defaults):
        assert source["pqc_publish_s3"] is False
        assert source["pqc_publish_s3_link_hours"] == 0
    publish_keys = {k: v for k, v in settings.items() if k.startswith("pqc_publish_s3")}
    assert publish_keys == {k: v for k, v in defaults.items() if k.startswith("pqc_publish_s3")}


def test_the_upload_runs_only_when_asked_and_before_the_job_can_fail_on_open_findings():
    tasks = yaml.safe_load((REPORT_ROLE / "tasks/main.yml").read_text())
    names = [t["name"] for t in tasks]
    publish = next(t for t in tasks if "publish.yml" in str(t.get("ansible.builtin.include_tasks")))
    assert publish["when"] == "pqc_publish_s3 | bool"
    assert names.index(publish["name"]) < names.index("Fail when scored findings are open (pqc_fail_on_open)")
    assert names.index(publish["name"]) > names.index("Write the checksum manifest (SHA256SUMS.txt)")
