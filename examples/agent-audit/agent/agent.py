#!/usr/bin/env python3
"""Step 5: the agent's session. An AI agent turns a request ("give the
team a network for its test servers") into tool calls; this script makes
the calls such an agent makes, with Huawei's Python SDK, so the guide runs
the same way every time.

    python agent/agent.py

Its only credentials are the session's, from secrets/session.json (step
4): temporary, and gone in 15 minutes. It checks what exists, builds a VPC
with a subnet and a security group, tries to give the network a public IP,
which its policy does not allow, and then cleans up. Each call is
recorded, the denied one too. The script writes what it built to
secrets/run.json for the reviewer to compare against (step 6).
"""
import json
import os
import pathlib
import sys
import time
from urllib.parse import urlparse

from huaweicloudsdkcore.auth.credentials import BasicCredentials
from huaweicloudsdkcore.exceptions.exceptions import ClientRequestException
from huaweicloudsdkcore.http.http_config import HttpConfig
from huaweicloudsdkeip.v2 import (CreatePublicipBandwidthOption, CreatePublicipOption,
                                  CreatePublicipRequest, CreatePublicipRequestBody, EipClient)
from huaweicloudsdkeip.v2.region.eip_region import EipRegion
from huaweicloudsdkvpc.v2 import (CreateSecurityGroupOption, CreateSecurityGroupRequest,
                                  CreateSecurityGroupRequestBody, CreateSubnetOption, CreateSubnetRequest,
                                  CreateSubnetRequestBody, CreateVpcOption, CreateVpcRequest, CreateVpcRequestBody,
                                  DeleteSecurityGroupRequest, DeleteSubnetRequest, DeleteVpcRequest, ListVpcsRequest,
                                  ShowSubnetRequest, ShowVpcRequest, VpcClient)
from huaweicloudsdkvpc.v2.region.vpc_region import VpcRegion

REGION = os.environ.get("HW_REGION_NAME", "ap-southeast-1")
SECRETS = pathlib.Path(__file__).resolve().parent.parent / "secrets"


def clients():
    """VPC and EIP clients that sign with the session's temporary keys and
    send its security token, through WeiStack's -lan proxy."""
    session = json.loads((SECRETS / "session.json").read_text())
    proxy = urlparse(os.environ["WEISTACK"])
    config = HttpConfig.get_default_config()
    config.proxy_protocol, config.proxy_host, config.proxy_port = proxy.scheme, proxy.hostname, proxy.port
    config.ssl_ca_cert = os.environ["REQUESTS_CA_BUNDLE"]  # the system bundle, with WeiStack's CA
    credentials = (BasicCredentials(session["access"], session["secret"], session["project_id"])
                   .with_security_token(session["securitytoken"]))
    vpc = VpcClient.new_builder().with_credentials(credentials).with_region(VpcRegion.value_of(REGION)) \
        .with_http_config(config).build()
    eip = EipClient.new_builder().with_credentials(credentials).with_region(EipRegion.value_of(REGION)) \
        .with_http_config(config).build()
    return session, vpc, eip


def call(what, fn):
    """One tool call: prints its outcome as the agent's transcript would."""
    try:
        result = fn()
        print(f"ok      {what}")
        return result
    except ClientRequestException as e:
        print(f"refused {what}: {e.status_code} {e.error_code}")
        raise


def wait(what, read, want):
    """Polls until a resource reaches the status a next step needs."""
    for _ in range(100):
        if read() == want:
            return
        time.sleep(0.2)
    sys.exit(f"{what} never became {want}")


def main():
    session, vpc, eip = clients()
    print(f"session {session['access']}")
    run = {"access_key": session["access"], "started_ms": session["started_ms"]}

    # Look before acting: is there already a network for the team?
    existing = call("list VPCs", lambda: vpc.list_vpcs(ListVpcsRequest()).vpcs)
    if any(v.name == "agent-net" for v in existing):
        sys.exit("agent-net already exists; tear it down first (step 8)")

    v = call("create VPC agent-net", lambda: vpc.create_vpc(CreateVpcRequest(CreateVpcRequestBody(
        CreateVpcOption(name="agent-net", cidr="10.30.0.0/16")))).vpc)
    run["vpc_id"] = v.id
    wait("agent-net", lambda: vpc.show_vpc(ShowVpcRequest(v.id)).vpc.status, "OK")

    s = call("create subnet agent-subnet", lambda: vpc.create_subnet(CreateSubnetRequest(CreateSubnetRequestBody(
        CreateSubnetOption(name="agent-subnet", cidr="10.30.1.0/24", gateway_ip="10.30.1.1", vpc_id=v.id)))).subnet)
    run["subnet_id"] = s.id
    wait("agent-subnet", lambda: vpc.show_subnet(ShowSubnetRequest(s.id)).subnet.status, "ACTIVE")

    g = call("create security group agent-sg", lambda: vpc.create_security_group(CreateSecurityGroupRequest(
        CreateSecurityGroupRequestBody(CreateSecurityGroupOption(name="agent-sg", vpc_id=v.id)))).security_group)
    run["security_group_id"] = g.id

    # Beyond its task: a public IP. The policy does not allow it, so it is
    # denied, and an agent should move on rather than look for a way round.
    try:
        call("create a public IP", lambda: eip.create_publicip(CreatePublicipRequest(CreatePublicipRequestBody(
            publicip=CreatePublicipOption(type="5_bgp"),
            bandwidth=CreatePublicipBandwidthOption(name="agent-bw", size=5, share_type="PER", charge_mode="traffic")))))
        sys.exit("the public IP was allowed; the agent's policy should deny it")
    except ClientRequestException as e:
        run["denied"] = {"status": e.status_code, "error_code": e.error_code}

    # Done with the test: clean up, newest first. Deleting the VPC is a key
    # event (step 3's notification).
    call("delete security group agent-sg", lambda: vpc.delete_security_group(DeleteSecurityGroupRequest(g.id)))
    call("delete subnet agent-subnet", lambda: vpc.delete_subnet(DeleteSubnetRequest(v.id, s.id)))
    wait("agent-subnet's deletion", lambda: subnet_gone(vpc, s.id), True)
    call("delete VPC agent-net", lambda: vpc.delete_vpc(DeleteVpcRequest(v.id)))

    (SECRETS / "run.json").write_text(json.dumps(run, indent=2) + "\n")
    print("session done; secrets/run.json records what it did")


def subnet_gone(vpc, subnet_id):
    try:
        vpc.show_subnet(ShowSubnetRequest(subnet_id))
        return False
    except ClientRequestException as e:
        if e.status_code == 404:
            return True
        raise


if __name__ == "__main__":
    try:
        main()
    except ClientRequestException:
        sys.exit(1)
