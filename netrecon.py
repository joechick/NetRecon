
# NetRecon - Network Security Scanner
# Author: Jennifer Kinsey
# Version: 1.0.0

import ipaddress
import socket
import errno
import time
import csv
import json
import http.client

from datetime import datetime, timezone
from pathlib import Path


VERSION = "1.0.0"

COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MS SQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "Alternate HTTP",
    8080: "Alternate HTTP",
    8443: "Alternate HTTPS",
    27017: "MongoDB"
}


SECURITY_RULES = {
    21: (
        "HIGH",
        "FTP may transmit credentials without encryption.",
        "Use SFTP or FTPS instead."
    ),
    22: (
        "LOW",
        "SSH may be subject to unauthorized login attempts.",
        "Use key-based authentication and restrict access."
    ),
    23: (
        "HIGH",
        "Telnet may transmit credentials in plaintext.",
        "Disable Telnet and use SSH instead."
    ),
    25: (
        "MEDIUM",
        "SMTP may be improperly configured.",
        "Review relay restrictions and TLS settings."
    ),
    53: (
        "MEDIUM",
        "DNS may expose unnecessary functionality.",
        "Restrict recursion to authorized clients."
    ),
    80: (
        "MEDIUM",
        "HTTP may transmit sensitive information without encryption.",
        "Use HTTPS for sensitive communications."
    ),
    110: (
        "HIGH",
        "POP3 may transmit credentials without encryption.",
        "Require encrypted connections."
    ),
    139: (
        "HIGH",
        "Legacy NetBIOS services may be unnecessarily exposed.",
        "Disable NetBIOS if it is not required."
    ),
    443: (
        "INFO",
        "HTTPS security depends on TLS configuration.",
        "Review certificates and supported TLS versions."
    ),
    445: (
        "HIGH",
        "SMB may expose file-sharing services.",
        "Restrict access to trusted systems."
    ),
    1433: (
        "HIGH",
        "Microsoft SQL Server may be unnecessarily exposed.",
        "Restrict database access."
    ),
    3306: (
        "HIGH",
        "MySQL may be accessible to unauthorized clients.",
        "Restrict access to authorized applications."
    ),
    3389: (
        "HIGH",
        "RDP may allow unauthorized remote access.",
        "Require MFA and restrict remote access."
    ),
    5432: (
        "HIGH",
        "PostgreSQL may be unnecessarily exposed.",
        "Review authentication and access controls."
    ),
    5900: (
        "HIGH",
        "VNC may expose remote desktop functionality.",
        "Restrict access and require encryption."
    ),
    6379: (
        "HIGH",
        "Redis may be accessible without adequate controls.",
        "Require authentication and restrict access."
    ),
    8080: (
        "MEDIUM",
        "An alternate HTTP service may use unencrypted traffic.",
        "Verify the service and review access controls."
    ),
    27017: (
        "HIGH",
        "MongoDB may be unnecessarily exposed.",
        "Require authentication and restrict access."
    )
}


DISCLAIMER = (
    "Findings are based on observed responses and common port "
    "associations. Review priorities are not confirmed "
    "vulnerability ratings. Localhost results do not establish "
    "external exposure. Unidentified services may still be active."
)


def display_banner():
    print("=" * 70)
    print(f"                     NETRECON v{VERSION}")
    print("              Network Reconnaissance Tool")
    print("=" * 70)
    print("For authorized security testing only.")


def get_target():
    while True:
        target = input("\nEnter target IP address: ").strip()

        try:
            address = ipaddress.ip_address(target)

            if not address.is_loopback:
                print("[!] Testing is limited to localhost.")
                continue

            return address

        except ValueError:
            print("[!] Invalid IP address. Please try again.")


def get_ports():
    while True:
        print("\nSelect a scan type:")
        print("1. Common ports")
        print("2. Custom ports")

        choice = input("\nEnter your choice: ").strip()

        if choice == "1":
            return sorted(COMMON_SERVICES.keys())

        elif choice == "2":
            raw_ports = input(
                "Enter ports separated by commas: "
            )

            try:
                ports = [
                    int(port.strip())
                    for port in raw_ports.split(",")
                ]

                if not all(1 <= port <= 65535 for port in ports):
                    print("[!] Ports must be between 1 and 65535.")
                    continue

                return sorted(set(ports))

            except ValueError:
                print("[!] Enter valid port numbers.")

        else:
            print("[!] Invalid selection.")


def identify_service(port):
    return COMMON_SERVICES.get(port, "Unknown")


def scan_port(target, port):
    if not target.is_loopback:
        return "BLOCKED"

    family = (
        socket.AF_INET
        if target.version == 4
        else socket.AF_INET6
    )

    try:
        with socket.socket(family, socket.SOCK_STREAM) as scanner:
            scanner.settimeout(1)

            result = scanner.connect_ex(
                (str(target), port)
            )

            if result == 0:
                return "OPEN"

            if result == errno.ECONNREFUSED:
                return "CLOSED"

            if result == errno.ETIMEDOUT:
                return "TIMEOUT"

            return f"UNKNOWN ({result})"

    except TimeoutError:
        return "TIMEOUT"

    except OSError as error:
        return f"ERROR ({error.errno})"


def detect_service(target, port, status):
    detection = {
        "observed_service": "Not detected",
        "http_status": None,
        "server_header": None,
        "detection_method": None
    }

    if status != "OPEN" or not target.is_loopback:
        return detection

    # Only probe designated local HTTP test ports.
    test_ports = {80, 8000, 8080, 12345}

    if port not in test_ports:
        return detection

    connection = None

    try:
        connection = http.client.HTTPConnection(
            str(target),
            port,
            timeout=2
        )

        connection.request(
            "HEAD",
            "/",
            headers={"User-Agent": "NetRecon/" + VERSION}
        )

        response = connection.getresponse()

        detection["observed_service"] = "HTTP"
        detection["http_status"] = response.status
        detection["server_header"] = response.getheader(
            "Server"
        )
        detection["detection_method"] = "HTTP HEAD response"

    except (OSError, http.client.HTTPException):
        pass

    finally:
        if connection is not None:
            connection.close()

    return detection


def assess_risk(port, status, detection):
    if status != "OPEN":
        return None

    if detection["observed_service"] == "HTTP":
        return {
            "risk": "MEDIUM",
            "concern": (
                "An unencrypted HTTP service was observed."
            ),
            "recommendation": (
                "Use HTTPS when transmitting sensitive "
                "information and review access controls."
            ),
            "basis": "Observed HTTP response"
        }

    risk, concern, recommendation = SECURITY_RULES.get(
        port,
        (
            "INFO",
            "An active TCP service was detected.",
            "Verify that the service is authorized and necessary."
        )
    )

    return {
        "risk": risk,
        "concern": concern,
        "recommendation": recommendation,
        "basis": "Common port association"
    }


def export_csv(report, filepath):
    fieldnames = [
        "timestamp",
        "target",
        "port",
        "protocol",
        "status",
        "common_service",
        "observed_service",
        "http_status",
        "server_header",
        "detection_method",
        "review_priority",
        "assessment_basis",
        "concern",
        "recommendation",
        "disclaimer"
    ]

    with open(filepath, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for result in report["results"]:
            assessment = result["assessment"] or {}
            detection = result["detection"]

            server_header = detection["server_header"] or ""

            # Prevent spreadsheet formula interpretation.
            if server_header.lstrip().startswith(
                ("=", "+", "-", "@")
            ):
                server_header = "'" + server_header

            writer.writerow({
                "timestamp": report["timestamp"],
                "target": report["target"],
                "port": result["port"],
                "protocol": "TCP",
                "status": result["status"],
                "common_service": result["service"],
                "observed_service": detection["observed_service"],
                "http_status": detection["http_status"],
                "server_header": server_header,
                "detection_method": detection["detection_method"],
                "review_priority": assessment.get("risk", ""),
                "assessment_basis": assessment.get("basis", ""),
                "concern": assessment.get("concern", ""),
                "recommendation": assessment.get("recommendation", ""),
                "disclaimer": DISCLAIMER
            })

    print(f"[+] CSV report saved: {filepath}")


def export_json(report, filepath):
    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"[+] JSON report saved: {filepath}")


def export_reports(report):
    while True:
        print("\nEXPORT OPTIONS")
        print("-" * 50)
        print("1. Export CSV report")
        print("2. Export JSON report")
        print("3. Export both formats")
        print("4. Do not export")

        choice = input("\nEnter your choice: ").strip()

        if choice in ("1", "2", "3", "4"):
            break

        print("[!] Invalid selection.")

    if choice == "4":
        print("[+] Report export skipped.")
        return

    try:
        report_folder = (
            Path(__file__).resolve().parent / "reports"
        )

        report_folder.mkdir(
            parents=True,
            exist_ok=True
        )

    except OSError as error:
        print(f"[!] Could not create reports folder: {error}")
        return

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = f"netrecon_{timestamp}"

    if choice in ("1", "3"):
        try:
            export_csv(
                report,
                report_folder / f"{filename}.csv"
            )

        except OSError as error:
            print(f"[!] CSV export failed: {error}")

    if choice in ("2", "3"):
        try:
            export_json(
                report,
                report_folder / f"{filename}.json"
            )

        except OSError as error:
            print(f"[!] JSON export failed: {error}")


def main():
    display_banner()

    target = get_target()
    ports = get_ports()

    results = []

    scan_timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    start_time = time.perf_counter()

    print(f"\n[+] Target: {target}")
    print(f"[+] Ports to scan: {len(ports)}")
    print("[+] Starting scan...\n")

    print(
        f"{'PORT':<8}"
        f"{'STATUS':<18}"
        f"{'COMMON SERVICE':<22}"
        f"{'OBSERVED SERVICE'}"
    )

    print("-" * 70)

    for port in ports:
        status = scan_port(target, port)
        service = identify_service(port)

        detection = detect_service(
            target,
            port,
            status
        )

        assessment = assess_risk(
            port,
            status,
            detection
        )

        results.append({
            "port": port,
            "status": status,
            "service": service,
            "detection": detection,
            "assessment": assessment
        })

        observed = detection["observed_service"]

        print(
            f"{port:<8}"
            f"{status:<18}"
            f"{service:<22}"
            f"{observed}"
        )

    elapsed_time = time.perf_counter() - start_time

    open_ports = sum(
        1 for result in results
        if result["status"] == "OPEN"
    )

    closed_ports = sum(
        1 for result in results
        if result["status"] == "CLOSED"
    )

    detected_services = sum(
        1 for result in results
        if result["detection"]["observed_service"]
        != "Not detected"
    )

    other_ports = len(results) - open_ports - closed_ports

    print("\n" + "=" * 70)
    print("SCAN SUMMARY")
    print("=" * 70)

    print(f"Target:             {target}")
    print(f"Ports scanned:      {len(ports)}")
    print(f"Open ports:         {open_ports}")
    print(f"Closed ports:       {closed_ports}")
    print(f"Other results:      {other_ports}")
    print(f"Services detected:  {detected_services}")
    print(f"Scan duration:      {elapsed_time:.2f} seconds")

    print("\n" + "=" * 70)
    print("SECURITY ASSESSMENT")
    print("=" * 70)

    risk_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    findings = [
        result for result in results
        if result["assessment"] is not None
    ]

    if not findings:
        print("No open TCP ports were detected.")

    for finding in findings:
        assessment = finding["assessment"]
        detection = finding["detection"]

        risk = assessment["risk"]
        risk_counts[risk] += 1

        print(f"\n[{risk}] Port {finding['port']}")
        print(f"Common service: {finding['service']}")

        print(
            "Observed service: "
            + detection["observed_service"]
        )

        if detection["server_header"]:
            print(
                "Server header: "
                + repr(detection["server_header"])
            )

        if detection["http_status"] is not None:
            print(
                f"HTTP status: {detection['http_status']}"
            )

        print(f"Assessment basis: {assessment['basis']}")
        print(f"Concern: {assessment['concern']}")
        print(f"Recommendation: {assessment['recommendation']}")

    print("\nSECURITY FINDINGS SUMMARY")
    print("-" * 50)

    for risk, count in risk_counts.items():
        print(f"{risk:<10}: {count}")

    print("\nDisclaimer:")
    print(DISCLAIMER)

    report = {
        "tool": "NetRecon",
        "version": VERSION,
        "author": "Jennifer Kinsey",
        "timestamp": scan_timestamp,
        "target": str(target),
        "protocol": "TCP",
        "scan_type": "TCP Connect Scan",
        "summary": {
            "ports_scanned": len(ports),
            "open_ports": open_ports,
            "closed_ports": closed_ports,
            "other_results": other_ports,
            "detected_services": detected_services,
            "duration_seconds": round(elapsed_time, 4)
        },
        "security_findings": risk_counts,
        "disclaimer": DISCLAIMER,
        "results": results
    }

    print("\n[+] Scan complete.")

    export_reports(report)


if __name__ == "__main__":
    try:
        main()

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")

    except EOFError:
        print("\n[!] Input ended. Operation cancelled.")
