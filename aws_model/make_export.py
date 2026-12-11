"""Generates a SYNTHETIC AWS export with moto (an AWS emulator), not from any live account.
Generic shape: a core VPC with public / private / internal subnets over three AZs,
a peer VPC in another region, a peer VPC in another account.
Writes the outputs of the describe-* calls listed in README, per account and region,
in the layout Batfish reads: snapshot/aws_configs/<account>/<region>/<call>.json
"""
import os, json, pathlib, shutil
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION="us-east-1")
import boto3
from moto import mock_aws

OUT = pathlib.Path(__file__).resolve().parent / "snapshot"
CORE_REGION, PEER_REGION = "us-east-1", "eu-west-1"   # arbitrary emulator regions
STG_ACCOUNT = "222222222222"

CALLS = [  # boto3 method, CLI command, response key
    ("describe_vpcs", "describe-vpcs", "Vpcs"),
    ("describe_subnets", "describe-subnets", "Subnets"),
    ("describe_route_tables", "describe-route-tables", "RouteTables"),
    ("describe_security_groups", "describe-security-groups", "SecurityGroups"),
    ("describe_network_acls", "describe-network-acls", "NetworkAcls"),
    ("describe_network_interfaces", "describe-network-interfaces", "NetworkInterfaces"),
    ("describe_instances", "describe-instances", "Reservations"),
    ("describe_vpc_peering_connections", "describe-vpc-peering-connections", "VpcPeeringConnections"),
    ("describe_internet_gateways", "describe-internet-gateways", "InternetGateways"),
    ("describe_prefix_lists", "describe-prefix-lists", "PrefixLists"),
    ("describe_vpc_endpoints", "describe-vpc-endpoints", "VpcEndpoints"),
]

def tag(name):
    return [{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}]

def sg(ec2, vpc, name):
    return ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]

def allow(ec2, gid, port, cidr=None, group=None, user=None):
    perm = {"IpProtocol": "tcp", "FromPort": port, "ToPort": port}
    if cidr: perm["IpRanges"] = [{"CidrIp": cidr}]
    if group:
        pair = {"GroupId": group}
        if user: pair["UserId"] = user
        perm["UserIdGroupPairs"] = [pair]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[perm])

def instance(ec2, subnet, sgid, name):
    ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro",
                      SubnetId=subnet, SecurityGroupIds=[sgid], TagSpecifications=tag(name))

def main():
    if OUT.exists():
        shutil.rmtree(OUT)
    notes = []
    with mock_aws():
        core = boto3.client("ec2", CORE_REGION)
        peer = boto3.client("ec2", PEER_REGION)
        core_acct = boto3.client("sts").get_caller_identity()["Account"]
        cred = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{STG_ACCOUNT}:role/read-only", RoleSessionName="export")["Credentials"]
        stg = boto3.client("ec2", CORE_REGION, aws_access_key_id=cred["AccessKeyId"],
                           aws_secret_access_key=cred["SecretAccessKey"], aws_session_token=cred["SessionToken"])

        v_core = core.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        v_peer = peer.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
        v_stg = stg.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]

        subnets = {}
        for i, az in enumerate("abc"):
            for tier, base in (("pub", 0), ("prv", 10), ("int", 20)):
                subnets[f"{tier}-{az}"] = core.create_subnet(VpcId=v_core, CidrBlock=f"10.0.{base + i}.0/24",
                                                             AvailabilityZone=f"{CORE_REGION}{az}")["Subnet"]["SubnetId"]
        s_peer = peer.create_subnet(VpcId=v_peer, CidrBlock="10.1.0.0/24", AvailabilityZone=f"{PEER_REGION}a")["Subnet"]["SubnetId"]
        s_stg = stg.create_subnet(VpcId=v_stg, CidrBlock="10.2.0.0/24", AvailabilityZone=f"{CORE_REGION}a")["Subnet"]["SubnetId"]

        igw = core.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        core.attach_internet_gateway(InternetGatewayId=igw, VpcId=v_core)

        pcx_region = core.create_vpc_peering_connection(VpcId=v_core, PeerVpcId=v_peer, PeerRegion=PEER_REGION)["VpcPeeringConnection"]["VpcPeeringConnectionId"]
        peer.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx_region)
        pcx_acct = core.create_vpc_peering_connection(VpcId=v_core, PeerVpcId=v_stg, PeerOwnerId=STG_ACCOUNT)["VpcPeeringConnection"]["VpcPeeringConnectionId"]
        stg.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx_acct)

        rt_pub = core.create_route_table(VpcId=v_core)["RouteTable"]["RouteTableId"]
        core.create_route(RouteTableId=rt_pub, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
        rt_prv = core.create_route_table(VpcId=v_core)["RouteTable"]["RouteTableId"]
        core.create_route(RouteTableId=rt_prv, DestinationCidrBlock="10.1.0.0/16", VpcPeeringConnectionId=pcx_region)
        rt_int = core.create_route_table(VpcId=v_core)["RouteTable"]["RouteTableId"]
        core.create_route(RouteTableId=rt_int, DestinationCidrBlock="10.1.0.0/16", VpcPeeringConnectionId=pcx_region)
        core.create_route(RouteTableId=rt_int, DestinationCidrBlock="10.2.0.0/16", VpcPeeringConnectionId=pcx_acct)
        for k, sid in subnets.items():
            core.associate_route_table(RouteTableId={"pub": rt_pub, "prv": rt_prv, "int": rt_int}[k[:3]], SubnetId=sid)
        rt_peer = peer.create_route_table(VpcId=v_peer)["RouteTable"]["RouteTableId"]
        peer.create_route(RouteTableId=rt_peer, DestinationCidrBlock="10.0.0.0/16", VpcPeeringConnectionId=pcx_region)
        peer.associate_route_table(RouteTableId=rt_peer, SubnetId=s_peer)
        rt_stg = stg.create_route_table(VpcId=v_stg)["RouteTable"]["RouteTableId"]
        stg.create_route(RouteTableId=rt_stg, DestinationCidrBlock="10.0.20.0/22", VpcPeeringConnectionId=pcx_acct)
        stg.associate_route_table(RouteTableId=rt_stg, SubnetId=s_stg)

        # custom NACL on internal subnets; moto returns it with no default entries (AWS adds rule 32767 deny)
        acl = core.create_network_acl(VpcId=v_core)["NetworkAcl"]["NetworkAclId"]
        for n, (cidr, egress) in enumerate([("10.0.0.0/16", False), ("10.0.0.0/16", True), ("10.1.0.0/16", False),
                                            ("10.1.0.0/16", True), ("10.2.0.0/16", False), ("10.2.0.0/16", True)]):
            core.create_network_acl_entry(NetworkAclId=acl, RuleNumber=100 + n * 10, Protocol="-1", RuleAction="allow",
                                          Egress=egress, CidrBlock=cidr)
        assoc = core.describe_network_acls(Filters=[{"Name": "vpc-id", "Values": [v_core]}, {"Name": "default", "Values": ["true"]}])["NetworkAcls"][0]["Associations"]
        for a in assoc:
            if a["SubnetId"] in [subnets[f"int-{z}"] for z in "abc"]:
                core.replace_network_acl_association(AssociationId=a["NetworkAclAssociationId"], NetworkAclId=acl)

        g = {n: sg(core, v_core, n) for n in ("web", "app", "db", "cache", "files")}
        allow(core, g["web"], 443, cidr="0.0.0.0/0")
        allow(core, g["app"], 8080, group=g["web"])
        allow(core, g["db"], 5432, group=g["app"])
        allow(core, g["cache"], 6379, group=g["app"])
        allow(core, g["files"], 2049, group=g["app"])
        g_peer = sg(peer, v_peer, "peer-app")
        g_stg = sg(stg, v_stg, "staging-app")
        # peer region -> db: by CIDR (the form AWS accepts across regions)
        allow(core, g["db"], 5432, cidr="10.1.0.0/16")
        # peer account, same region -> cache: by account/group reference (accepted by AWS in the same region)
        try:
            allow(core, g["cache"], 6379, group=g_stg, user=STG_ACCOUNT)
            notes.append("emulator accepted the cross-account group reference")
        except Exception as e:
            notes.append(f"emulator cannot store a cross-account group reference ({type(e).__name__}); CIDR 10.2.0.0/24 used instead")
            allow(core, g["cache"], 6379, cidr="10.2.0.0/24")
        # deliberate: the peer-region group lets the core app group in by group id, the form AWS refuses across Regions.
        try:
            allow(peer, g_peer, 9100, group=g["app"])
            notes.append(f"emulator accepted a cross-region security-group reference ({g_peer} in {PEER_REGION} <- {g['app']} in {CORE_REGION})")
        except Exception as e:
            notes.append(f"emulator refused the cross-region reference: {e}")

        instance(core, subnets["pub-a"], g["web"], "web-1")
        instance(core, subnets["prv-a"], g["app"], "app-1")
        instance(core, subnets["int-a"], g["db"], "db-1")
        instance(core, subnets["int-b"], g["cache"], "cache-1")
        instance(core, subnets["int-c"], g["files"], "files-1")
        instance(peer, s_peer, g_peer, "peer-1")
        instance(stg, s_stg, g_stg, "staging-1")

        for acct, region, client in ((core_acct, CORE_REGION, core), (core_acct, PEER_REGION, peer), (STG_ACCOUNT, CORE_REGION, stg)):
            d = OUT / "aws_configs" / acct / region
            d.mkdir(parents=True)
            for method, cli, key in CALLS:
                resp = getattr(client, method)()
                resp.pop("ResponseMetadata", None)
                if key == "PrefixLists":
                    # moto returns AWS-managed prefix lists without their Cidrs; no rule here uses one
                    dropped = [pl["PrefixListName"] for pl in resp[key] if "Cidrs" not in pl]
                    resp[key] = [pl for pl in resp[key] if "Cidrs" in pl]
                    if dropped:
                        notes.append(f"{acct}/{region}: {len(dropped)} prefix lists without Cidrs left out (emulator gap, unused by any rule)")
                if key == "NetworkAcls":
                    # AWS returns rule 32767 (deny all) in each direction; moto leaves it out of custom ACLs.
                    # Written into the export, as AWS returns it, so that Batfish reads the same rules.
                    for nacl in resp[key]:
                        have = {e["Egress"] for e in nacl["Entries"] if e["RuleNumber"] == 32767}
                        for egress in (False, True):
                            if egress not in have:
                                nacl["Entries"].append({"CidrBlock": "0.0.0.0/0", "Egress": egress, "Protocol": "-1",
                                                        "RuleAction": "deny", "RuleNumber": 32767})
                        if len(have) < 2:
                            notes.append(f"{acct}/{region} {nacl['NetworkAclId']}: rule 32767 deny written for {2 - len(have)} direction(s) (emulator returned none)")
                if key == "VpcPeeringConnections":
                    # moto leaves out CidrBlockSet, which AWS returns and Batfish reads
                    for pcx in resp[key]:
                        for side in ("AccepterVpcInfo", "RequesterVpcInfo"):
                            info = pcx[side]
                            if "CidrBlockSet" not in info and "CidrBlock" in info:
                                info["CidrBlockSet"] = [{"CidrBlock": info["CidrBlock"]}]
                                notes.append(f"{acct}/{region} {pcx['VpcPeeringConnectionId']} {side}: CidrBlockSet added from CidrBlock")
                (d / f"{cli}.json").write_text(json.dumps(resp, indent=1, default=str) + "\n")
    (OUT / "GENERATED_BY_EMULATOR.txt").write_text("Synthetic export generated with moto, an AWS emulator. Not a live account.\n" + "\n".join(notes) + "\n")
    print("\n".join(notes)); print("written", OUT)

if __name__ == "__main__":
    main()
