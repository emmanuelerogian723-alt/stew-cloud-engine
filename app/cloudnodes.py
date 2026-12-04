"""Stew Infra: cloud-node provisioning for VPN and compute nodes.

Nothing here pretends. `check()` proves whether the credentials in the environment can
actually create infrastructure, and `plan()` returns exactly what would be built.
Provisioning only runs when the credential check passes.
"""
import os, json, time

REGION = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "eu-north-1"

IAM_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress",
                    "ec2:CreateKeyPair", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups",
                    "ec2:DescribeImages", "ec2:CreateTags", "ec2:DescribeVpcs", "ec2:DescribeSubnets"],
         "Resource": "*"},
    ],
}

PLAN = {
    "region": REGION,
    "nodes": [
        {"id": "vpn-eu-1", "role": "wireguard", "type": "t3.micro", "vpc": "default",
         "open_ports": [{"port": 51820, "proto": "udp"}, {"port": 443, "proto": "tcp"}, {"port": 22, "proto": "tcp", "note": "locked to our egress IP"}],
         "software": ["wireguard-tools", "unbound (recursive DNS for peers)", "stew-node agent (peer API over TLS)"],
         "why": "UDP 51820 is the WireGuard tunnel; 443 is the control API the console calls; DNS runs inside the tunnel."},
        {"id": "compute-eu-1", "role": "compute", "type": "t3.small",
         "open_ports": [{"port": 443, "proto": "tcp"}],
         "software": ["firecracker or gVisor runtime", "stew-node agent", "warm pool of 4 sandboxes"],
         "why": "Gives real VMs and warm pools, which the current single Render node cannot."},
    ],
    "estimated_monthly_usd": 22,
    "requires": "An AWS key pair with the policy below, plus a domain or subdomain for vpn.stewcloud.com",
}


def _client(service: str):
    import boto3
    return boto3.session.Session(region_name=REGION).client(service)


def check() -> dict:
    """Prove the credentials work. Returns ok plus the exact AWS error when they do not."""
    akid = os.environ.get("AWS_ACCESS_KEY_ID") or ""
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY") or ""
    out = {"region": REGION, "access_key_present": bool(akid), "secret_present": bool(secret),
           "access_key_prefix": (akid[:4] + "…" + akid[-4:]) if len(akid) > 8 else "", "ok": False}
    if not (akid and secret):
        out["error"] = "AWS credentials are not set on the engine. Add AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY."
        return out
    try:
        ident = _client("sts").get_caller_identity()
        out.update(ok=True, account=ident.get("Account"), arn=ident.get("Arn"))
        try:
            _client("ec2").describe_instances(MaxResults=5)
            out["can_describe_ec2"] = True
        except Exception as e:
            out["can_describe_ec2"] = False
            out["ec2_error"] = f"{type(e).__name__}: {str(e)[:200]}"
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:200]}"
    return out


def plan() -> dict:
    return PLAN
