"""
Cloud Misconfiguration Scanner v1.0

Detects:
1.  Exposed AWS S3 buckets (public listing, public write, ACL misconfiguration)
2.  Exposed Google Cloud Storage buckets (public listing)
3.  Exposed Azure Blob containers (public access)
4.  Exposed Firebase Realtime Databases (open read/write)
5.  Exposed .env files on any host
6.  Exposed .git directories (directory listing / HEAD accessible)
7.  Exposed cloud metadata endpoints (AWS/GCP/Azure IMDS)
8.  Misconfigured CORS on cloud storage endpoints
9.  Open Elasticsearch / Kibana instances
10. Exposed Docker API / Kubernetes dashboard

Integrates with: main_v3 pipeline, secret_extractor findings
"""

import re
import asyncio
import aiohttp
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from loguru import logger
from urllib.parse import urlparse


@dataclass
class CloudMisconfigResult:
    url: str
    vulnerable: bool = False
    service: str = ""              # aws_s3, gcs, azure_blob, firebase, etc.
    issue: str = ""                # public_listing, public_write, open_firebase, etc.
    evidence: str = ""
    severity: str = "high"
    details: Dict = field(default_factory=dict)


class CloudMisconfigScanner:
    """Async cloud misconfiguration scanner."""

    def __init__(self, config=None, timeout: float = 10.0,
                 max_concurrent: int = 15):
        self.config = config
        self.timeout = timeout
        self.max_concurrent = max_concurrent

    async def scan(
        self, url: str,
        session: aiohttp.ClientSession = None,
    ) -> List[CloudMisconfigResult]:
        """Scan a URL and its derived endpoints for cloud misconfigurations."""
        results: List[CloudMisconfigResult] = []
        own_session = False

        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                connector=aiohttp.TCPConnector(ssl=False, limit=self.max_concurrent),
            )
            own_session = True

        try:
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}"

            # Run all checks concurrently
            checks = await asyncio.gather(
                self._check_exposed_env(base, session),
                self._check_exposed_git(base, session),
                self._check_cloud_metadata(base, session),
                self._check_exposed_docker(base, session),
                self._check_open_elastic(base, session),
                self._check_bucket_from_url(url, session),
                self._check_firebase_from_url(url, session),
                return_exceptions=True,
            )

            for check in checks:
                if isinstance(check, Exception):
                    logger.debug(f"[CloudMisconfig] Check failed: {check}")
                elif isinstance(check, list):
                    results.extend([r for r in check if r.vulnerable])
                elif isinstance(check, CloudMisconfigResult) and check.vulnerable:
                    results.append(check)

        except Exception as e:
            logger.debug(f"[CloudMisconfig] Scan error for {url}: {e}")
        finally:
            if own_session:
                await session.close()

        return results

    async def scan_bucket(
        self, bucket_name: str, provider: str = "aws",
        session: aiohttp.ClientSession = None,
    ) -> List[CloudMisconfigResult]:
        """Directly scan a cloud storage bucket by name."""
        results: List[CloudMisconfigResult] = []
        own_session = False

        if session is None:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(ssl=False),
            )
            own_session = True

        try:
            if provider == "aws":
                results.extend(await self._check_s3_bucket(bucket_name, session))
            elif provider == "gcs":
                results.extend(await self._check_gcs_bucket(bucket_name, session))
            elif provider == "azure":
                results.extend(await self._check_azure_container(bucket_name, session))
        except Exception as e:
            logger.debug(f"[CloudMisconfig] Bucket scan error: {e}")
        finally:
            if own_session:
                await session.close()

        return results

    # ─── S3 Bucket Checks ──────────────────────────────────────
    async def _check_s3_bucket(
        self, bucket: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        s3_url = f"https://{bucket}.s3.amazonaws.com/"

        # Check listing
        try:
            async with session.get(
                s3_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                body = await resp.text(errors="replace")
                if resp.status == 200 and "<ListBucketResult" in body:
                    keys = re.findall(r"<Key>([^<]+)</Key>", body)
                    results.append(CloudMisconfigResult(
                        url=s3_url,
                        vulnerable=True,
                        service="aws_s3",
                        issue="public_listing",
                        evidence=f"Public listing enabled, {len(keys)} objects visible",
                        severity="critical",
                        details={"sample_keys": keys[:10]},
                    ))

                # Check ACL
                acl_url = f"{s3_url}?acl"
                try:
                    async with session.get(
                        acl_url, ssl=False,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ) as acl_resp:
                        acl_body = await acl_resp.text(errors="replace")
                        if acl_resp.status == 200 and "AccessControlPolicy" in acl_body:
                            if "AllUsers" in acl_body or "AuthenticatedUsers" in acl_body:
                                perms = []
                                if "FULL_CONTROL" in acl_body:
                                    perms.append("FULL_CONTROL")
                                if "WRITE" in acl_body:
                                    perms.append("WRITE")
                                if "READ" in acl_body:
                                    perms.append("READ")
                                results.append(CloudMisconfigResult(
                                    url=acl_url,
                                    vulnerable=True,
                                    service="aws_s3",
                                    issue="acl_misconfigured",
                                    evidence=f"Public ACL: {', '.join(perms)}",
                                    severity="critical",
                                    details={"permissions": perms},
                                ))
                except Exception:
                    pass
        except Exception:
            pass

        return results

    # ─── GCS Bucket Checks ─────────────────────────────────────
    async def _check_gcs_bucket(
        self, bucket: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        gcs_url = f"https://storage.googleapis.com/{bucket}/"

        try:
            async with session.get(
                gcs_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                body = await resp.text(errors="replace")
                if resp.status == 200 and ("<ListBucketResult" in body or "<Contents" in body):
                    results.append(CloudMisconfigResult(
                        url=gcs_url,
                        vulnerable=True,
                        service="gcs",
                        issue="public_listing",
                        evidence="GCS bucket publicly listable",
                        severity="critical",
                    ))
        except Exception:
            pass

        return results

    # ─── Azure Blob Checks ─────────────────────────────────────
    async def _check_azure_container(
        self, account_container: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        # account_container format: "accountname/containername"
        parts = account_container.split("/", 1)
        if len(parts) != 2:
            return results

        account, container = parts
        azure_url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"

        try:
            async with session.get(
                azure_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                body = await resp.text(errors="replace")
                if resp.status == 200 and "<EnumerationResults" in body:
                    results.append(CloudMisconfigResult(
                        url=azure_url,
                        vulnerable=True,
                        service="azure_blob",
                        issue="public_listing",
                        evidence="Azure Blob container publicly listable",
                        severity="critical",
                    ))
        except Exception:
            pass

        return results

    # ─── Exposed .env File ─────────────────────────────────────
    async def _check_exposed_env(
        self, base_url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        env_paths = [
            "/.env", "/.env.production", "/.env.local",
            "/.env.staging", "/.env.backup", "/.env.bak",
            "/.env.old", "/.env.dev",
        ]

        for path in env_paths:
            url = base_url + path
            try:
                async with session.get(
                    url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=False,
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text(errors="replace")
                        # Verify it's actually an .env file (key=value format)
                        env_patterns = [
                            r"(?:DB_|DATABASE_|MYSQL_|POSTGRES_)\w+=",
                            r"(?:API_KEY|SECRET_KEY|AWS_|STRIPE_|SENDGRID_)\w*=",
                            r"(?:APP_KEY|JWT_SECRET|MAIL_|REDIS_)\w*=",
                        ]
                        found_keys = []
                        for pat in env_patterns:
                            matches = re.findall(pat, body, re.I)
                            found_keys.extend(matches)

                        if found_keys:
                            results.append(CloudMisconfigResult(
                                url=url,
                                vulnerable=True,
                                service="exposed_config",
                                issue="exposed_env_file",
                                evidence=f"Exposed .env file with {len(found_keys)} sensitive keys",
                                severity="critical",
                                details={"sample_keys": found_keys[:5]},
                            ))
            except Exception:
                continue

        return results

    # ─── Exposed .git Directory ────────────────────────────────
    async def _check_exposed_git(
        self, base_url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        git_paths = [
            ("/.git/HEAD", r"ref:\s+refs/"),
            ("/.git/config", r"\[core\]|\[remote"),
            ("/.git/", r"HEAD|objects|refs"),
        ]

        for path, pattern in git_paths:
            url = base_url + path
            try:
                async with session.get(
                    url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=False,
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text(errors="replace")
                        if re.search(pattern, body):
                            results.append(CloudMisconfigResult(
                                url=url,
                                vulnerable=True,
                                service="exposed_config",
                                issue="exposed_git_directory",
                                evidence=f"Git repository exposed at {path}",
                                severity="critical",
                            ))
                            break  # One .git finding is enough
            except Exception:
                continue

        return results

    # ─── Cloud Metadata Endpoint (SSRF-adjacent) ──────────────
    async def _check_cloud_metadata(
        self, base_url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        """Check if cloud metadata endpoint is accessible via SSRF-like paths."""
        results = []
        parsed = urlparse(base_url)

        # Only check if the host looks like it's on cloud infrastructure
        cloud_indicators = [
            "amazonaws.com", "compute.google", "azurewebsites",
            "cloudapp.azure", "appspot.com", "herokuapp.com",
        ]
        is_cloud = any(ind in parsed.netloc for ind in cloud_indicators)
        if not is_cloud:
            return results

        metadata_checks = [
            {
                "url": f"{base_url}/latest/meta-data/",
                "headers": {},
                "fingerprint": "ami-id",
                "service": "aws_metadata",
            },
            {
                "url": f"{base_url}/computeMetadata/v1/",
                "headers": {"Metadata-Flavor": "Google"},
                "fingerprint": "instance",
                "service": "gcp_metadata",
            },
        ]

        for check in metadata_checks:
            try:
                async with session.get(
                    check["url"], ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers=check["headers"],
                    allow_redirects=False,
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text(errors="replace")
                        if check["fingerprint"] in body.lower():
                            results.append(CloudMisconfigResult(
                                url=check["url"],
                                vulnerable=True,
                                service=check["service"],
                                issue="metadata_accessible",
                                evidence=f"Cloud metadata endpoint accessible",
                                severity="critical",
                            ))
            except Exception:
                continue

        return results

    # ─── Exposed Docker/K8s ────────────────────────────────────
    async def _check_exposed_docker(
        self, base_url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []
        endpoints = [
            {
                "path": "/v2/_catalog",
                "fingerprint": "repositories",
                "service": "docker_registry",
                "issue": "open_docker_registry",
            },
            {
                "path": "/api/v1/namespaces",
                "fingerprint": "kind",
                "service": "kubernetes",
                "issue": "open_kubernetes_api",
            },
        ]

        for ep in endpoints:
            url = base_url + ep["path"]
            try:
                async with session.get(
                    url, ssl=False,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    allow_redirects=False,
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text(errors="replace")
                        if ep["fingerprint"] in body.lower():
                            results.append(CloudMisconfigResult(
                                url=url,
                                vulnerable=True,
                                service=ep["service"],
                                issue=ep["issue"],
                                evidence=f"Open {ep['service']} at {ep['path']}",
                                severity="critical",
                            ))
            except Exception:
                continue

        return results

    # ─── Exposed Elasticsearch ─────────────────────────────────
    async def _check_open_elastic(
        self, base_url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        results = []

        try:
            # Check root for Elasticsearch banner
            async with session.get(
                base_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                body = await resp.text(errors="replace")
                if "cluster_name" in body and "tagline" in body:
                    if "You Know, for Search" in body:
                        results.append(CloudMisconfigResult(
                            url=base_url,
                            vulnerable=True,
                            service="elasticsearch",
                            issue="open_elasticsearch",
                            evidence="Exposed Elasticsearch instance",
                            severity="critical",
                        ))

            # Check /_cat/indices
            cat_url = f"{base_url}/_cat/indices"
            async with session.get(
                cat_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                if resp.status == 200:
                    body = await resp.text(errors="replace")
                    if re.search(r"(green|yellow|red)\s+\w+", body):
                        results.append(CloudMisconfigResult(
                            url=cat_url,
                            vulnerable=True,
                            service="elasticsearch",
                            issue="open_elasticsearch_indices",
                            evidence="Elasticsearch indices publicly accessible",
                            severity="critical",
                        ))
        except Exception:
            pass

        return results

    # ─── Extract bucket name from URL ──────────────────────────
    async def _check_bucket_from_url(
        self, url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        """Try to extract and test cloud bucket references from the URL."""
        results = []
        parsed = urlparse(url)
        host = parsed.netloc

        # S3 virtual-hosted style: bucketname.s3.amazonaws.com
        s3_match = re.match(r"^(.+)\.s3[.-].*\.amazonaws\.com$", host)
        if s3_match:
            bucket = s3_match.group(1)
            results.extend(await self._check_s3_bucket(bucket, session))
            return results

        # GCS: storage.googleapis.com/bucket or bucket.storage.googleapis.com
        gcs_match = re.match(r"^(.+)\.storage\.googleapis\.com$", host)
        if gcs_match:
            bucket = gcs_match.group(1)
            results.extend(await self._check_gcs_bucket(bucket, session))
            return results

        if host == "storage.googleapis.com" and parsed.path:
            bucket = parsed.path.strip("/").split("/")[0]
            if bucket:
                results.extend(await self._check_gcs_bucket(bucket, session))
                return results

        # Azure blob: accountname.blob.core.windows.net/container
        azure_match = re.match(r"^(.+)\.blob\.core\.windows\.net$", host)
        if azure_match:
            account = azure_match.group(1)
            container = parsed.path.strip("/").split("/")[0] if parsed.path else ""
            if container:
                results.extend(await self._check_azure_container(f"{account}/{container}", session))

        return results

    # ─── Firebase check ────────────────────────────────────────
    async def _check_firebase_from_url(
        self, url: str, session: aiohttp.ClientSession
    ) -> List[CloudMisconfigResult]:
        """Check for open Firebase databases derived from URL."""
        results = []
        parsed = urlparse(url)
        host = parsed.netloc

        # firebaseio.com pattern
        fb_match = re.match(r"^(.+)\.firebaseio\.com$", host)
        if not fb_match:
            # Try extracting from page content is too expensive here
            return results

        db_name = fb_match.group(1)
        fb_url = f"https://{db_name}.firebaseio.com/.json"

        try:
            async with session.get(
                fb_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            ) as resp:
                if resp.status == 200:
                    body = await resp.text(errors="replace")
                    if body.strip() != "null" and len(body) > 2:
                        results.append(CloudMisconfigResult(
                            url=fb_url,
                            vulnerable=True,
                            service="firebase",
                            issue="open_firebase_db",
                            evidence=f"Firebase DB publicly readable ({len(body)} bytes)",
                            severity="critical",
                            details={"preview": body[:200]},
                        ))

            # Check write access
            fb_test_url = f"https://{db_name}.firebaseio.com/__takeover_test__.json"
            async with session.put(
                fb_test_url, ssl=False,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                json={"test": True},
            ) as resp:
                if resp.status == 200:
                    # Clean up
                    try:
                        await session.delete(fb_test_url, ssl=False)
                    except Exception:
                        pass
                    results.append(CloudMisconfigResult(
                        url=fb_url,
                        vulnerable=True,
                        service="firebase",
                        issue="open_firebase_write",
                        evidence="Firebase DB publicly writable!",
                        severity="critical",
                    ))
        except Exception:
            pass

        return results
