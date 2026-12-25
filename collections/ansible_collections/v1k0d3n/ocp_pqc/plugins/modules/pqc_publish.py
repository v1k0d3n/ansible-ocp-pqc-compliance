#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-compliance
# Apache License 2.0 (see LICENSE)
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: pqc_publish
short_description: Copy one audit run to an S3 bucket as a single ZIP
description:
  - Packs the named files of one run folder into a ZIP and uploads it to an S3 bucket. Works with any S3
    service (AWS, Ceph, NooBaa / OpenShift Data Foundation) through O(endpoint_url).
  - Never replaces an object. If the key already exists, the module fails and uploads nothing.
  - Can return a download link that expires (a presigned URL). Anyone who has the link can download the ZIP
    until it expires.
  - Reads the S3 keys from the environment (E(AWS_ACCESS_KEY_ID), E(AWS_SECRET_ACCESS_KEY), optionally
    E(AWS_SESSION_TOKEN)) or any other source boto3 supports. There is no option for them, so they cannot
    end up in a task or in the job output.
  - In automation controller, set them with a credential. The controller stores the environment of a job in
    the job record. It hides there what a credential set, not what a pod specification set.
  - The server certificate is always verified. Name a CA bundle in O(ca_file) for a private CA.
  - Runs where the task runs (the Ansible controller or execution environment). Changes nothing on the audited cluster.
version_added: "0.4.0"
author: ansible-ocp-pqc-compliance contributors (@v1k0d3n)
requirements:
  - boto3
options:
  src_dir:
    description: The run folder.
    type: path
    required: true
  files:
    description: Names of the files in O(src_dir) to pack. Plain names only, no folders.
    type: list
    elements: str
    required: true
  bucket:
    description: Bucket to upload to. It must exist.
    type: str
    required: true
  key:
    description: Object key for the ZIP, for example V(pqc-reports/<cluster>/pqc-report-<run>.zip).
    type: str
    required: true
  endpoint_url:
    description: Address of the S3 service, for example V(https://s3.example.com). Leave empty for AWS.
    type: str
  region:
    description: Region used to sign requests. Services other than AWS accept any value.
    type: str
    default: us-east-1
  ca_file:
    description: CA bundle (PEM) that verifies the S3 service. Leave empty to use the system trust store.
    type: path
  link_seconds:
    description: Lifetime of the download link in seconds. V(0) returns no link. S3 allows at most 604800 (7 days).
    type: int
    default: 0
  link_endpoint_url:
    description:
      - Address to build the download link for, when people reach the S3 service at another address than
        the job does (for example a route instead of an in-cluster service). Defaults to O(endpoint_url).
    type: str
notes:
  - In check mode the ZIP is built and hashed, nothing is uploaded and no link is made.
"""

EXAMPLES = r"""
- name: Upload a run and get a link that works for 24 hours
  v1k0d3n.ocp_pqc.pqc_publish:
    src_dir: reports/20261224T120000Z
    files: [report.html, findings.json, SHA256SUMS.txt]
    bucket: audit-evidence
    key: pqc-reports/cluster-a/pqc-report-20261224T120000Z.zip
    endpoint_url: https://s3.example.com
    link_seconds: 86400
  register: published
"""

RETURN = r"""
uri:
  description: Where the ZIP is, as V(s3://<bucket>/<key>).
  returned: always
  type: str
sha256:
  description: SHA-256 of the ZIP.
  returned: always
  type: str
size:
  description: Size of the ZIP in bytes.
  returned: always
  type: int
files:
  description: Number of files in the ZIP.
  returned: always
  type: int
url:
  description: Download link. Empty when O(link_seconds) is 0 or in check mode.
  returned: always
  type: str
url_expires:
  description: When the link stops working (UTC, ISO 8601). Empty when there is no link.
  returned: always
  type: str
"""

import datetime
import hashlib
import os
import re
import tempfile
import traceback
import zipfile

from ansible.module_utils.basic import AnsibleModule, missing_required_lib

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    HAS_BOTO3 = True
    BOTO3_IMPORT_ERROR = None
except ImportError:
    HAS_BOTO3 = False
    BOTO3_IMPORT_ERROR = traceback.format_exc()

    class BotoCoreError(Exception):
        """Stand-in so the except clauses below are valid without boto3."""

    class ClientError(Exception):
        """Stand-in so the except clauses below are valid without boto3."""

    class NoCredentialsError(BotoCoreError):
        """Stand-in so the except clauses below are valid without boto3."""

MAX_LINK_SECONDS = 604800
NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
KEY_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


class PublishError(Exception):
    """A problem to report to the user in one sentence."""


def check_inputs(src_dir, files, key, link_seconds):
    """Refuse anything that could pack the wrong file or write an odd key."""
    if not files:
        raise PublishError("no files to pack")
    if len(set(files)) != len(files):
        raise PublishError("a file is named twice")
    for name in files:
        if not NAME_OK.match(name):
            raise PublishError("not a plain file name: %s" % name)
        path = os.path.join(src_dir, name)
        if os.path.islink(path) or not os.path.isfile(path):
            raise PublishError("not a regular file in the run folder: %s" % name)
    if not KEY_OK.match(key) or "//" in key or "/../" in "/%s/" % key or "/./" in "/%s/" % key:
        raise PublishError("key may hold letters, digits, '.', '_', '-' and '/' only: %s" % key)
    if not 0 <= link_seconds <= MAX_LINK_SECONDS:
        raise PublishError("link_seconds must be between 0 and %d" % MAX_LINK_SECONDS)


def build_zip(src_dir, files, dest):
    """Pack files (sorted) under one folder named after the run. Returns (sha256, size)."""
    folder = os.path.basename(os.path.normpath(src_dir))
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            archive.write(os.path.join(src_dir, name), arcname="%s/%s" % (folder, name))
    digest = hashlib.sha256()
    with open(dest, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest(), os.path.getsize(dest)


def _code(error):
    return str(getattr(error, "response", {}).get("Error", {}).get("Code", ""))


def exists(client, bucket, key):
    try:
        client.head_object(Bucket=bucket, Key=key)
    except ClientError as error:
        if _code(error) in ("404", "NoSuchKey", "NotFound"):
            return False
        raise
    return True


def upload(client, bucket, key, path, sha256):
    """Upload, refusing to replace. The hash travels as object metadata."""
    if exists(client, bucket, key):
        raise PublishError("s3://%s/%s already exists. Nothing was uploaded." % (bucket, key))
    with open(path, "rb") as handle:
        client.put_object(Bucket=bucket, Key=key, Body=handle, ContentType="application/zip",
                          Metadata={"sha256": sha256})


def link(client, bucket, key, seconds, now=None):
    """Presigned GET link and the time it stops working."""
    url = client.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=seconds)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    expires = (now + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return url, expires


def make_client(endpoint_url, region, ca_file):
    """S3 client. Path-style addresses for other services than AWS: their
    host names rarely resolve with the bucket in front."""
    options = {"signature_version": "s3v4", "retries": {"max_attempts": 3}, "connect_timeout": 10, "read_timeout": 60}
    if endpoint_url:
        options["s3"] = {"addressing_style": "path"}
    return boto3.client("s3", endpoint_url=endpoint_url or None, region_name=region, verify=ca_file or True,
                        config=Config(**options))


def explain(error):
    """One sentence for an S3 error. Never the request, never a key."""
    if isinstance(error, NoCredentialsError):
        return ("No S3 keys were found. Set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY "
                "(AAP: attach an Amazon Web Services credential).")
    code = _code(error)
    if code in ("InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied", "403", "401"):
        return "The S3 service refused the keys or the action (%s)." % code
    if code in ("NoSuchBucket",):
        return "The bucket does not exist (NoSuchBucket)."
    text = " ".join(str(error).split())
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
        return "The certificate of the S3 service could not be verified. Name its CA in ca_file."
    return "The S3 service could not be used: %s" % text[:300]


def main():
    module = AnsibleModule(
        argument_spec=dict(
            src_dir=dict(type="path", required=True),
            files=dict(type="list", elements="str", required=True),
            bucket=dict(type="str", required=True),
            # An object name, not a secret: no_log=False tells the sanity check so.
            key=dict(type="str", required=True, no_log=False),
            endpoint_url=dict(type="str"),
            region=dict(type="str", default="us-east-1"),
            ca_file=dict(type="path"),
            link_seconds=dict(type="int", default=0),
            link_endpoint_url=dict(type="str"),
        ),
        supports_check_mode=True,
    )
    p = module.params
    for name in ("endpoint_url", "link_endpoint_url"):
        if p[name] and not p[name].startswith("https://"):
            module.fail_json(msg="%s must start with https://" % name)
    if p["ca_file"] and not os.path.isfile(p["ca_file"]):
        module.fail_json(msg="ca_file not found: %s" % p["ca_file"])
    try:
        check_inputs(p["src_dir"], p["files"], p["key"], p["link_seconds"])
    except PublishError as error:
        module.fail_json(msg=str(error))
    if not HAS_BOTO3 and not module.check_mode:
        module.fail_json(msg=missing_required_lib("boto3"), exception=BOTO3_IMPORT_ERROR)

    result = dict(changed=False, uri="s3://%s/%s" % (p["bucket"], p["key"]), files=len(p["files"]), url="", url_expires="")
    workdir = tempfile.mkdtemp(prefix="pqc-publish-", dir=module.tmpdir)
    path = os.path.join(workdir, os.path.basename(p["key"]))
    try:
        result["sha256"], result["size"] = build_zip(p["src_dir"], p["files"], path)
        if module.check_mode:
            module.exit_json(**result)
        upload(make_client(p["endpoint_url"], p["region"], p["ca_file"]), p["bucket"], p["key"], path, result["sha256"])
        result["changed"] = True
        if p["link_seconds"]:
            signer = make_client(p["link_endpoint_url"] or p["endpoint_url"], p["region"], p["ca_file"])
            result["url"], result["url_expires"] = link(signer, p["bucket"], p["key"], p["link_seconds"])
    except PublishError as error:
        module.fail_json(msg=str(error), **result)
    except (BotoCoreError, ClientError) as error:
        module.fail_json(msg=explain(error), **result)
    finally:
        if os.path.exists(path):
            os.remove(path)
        os.rmdir(workdir)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
