
# NetRecon

A Python-based network reconnaissance and security assessment tool designed to identify open TCP ports, detect HTTP services, evaluate potential security concerns, and generate structured security reports.

**Author:** Jennifer Kinsey  
**Current Version:** 0.7.0  
**Language:** Python  
**Dependencies:** Python Standard Library

## Project Overview

NetRecon was developed as a hands-on cybersecurity project to demonstrate network reconnaissance, socket programming, service detection, security assessment, automated reporting, and software testing.

The tool provides a command-line interface for performing controlled network security assessments and identifying services that may require further investigation.

## Features

- IPv4 and IPv6 address validation
- TCP connect scanning
- Common and custom port selection
- Automatic removal of duplicate port numbers
- Common service identification
- HTTP service detection
- HTTP response status collection
- Server header collection
- Port-based security assessment
- Evidence-based HTTP security assessment
- Defensive security recommendations
- Scan statistics and execution time
- CSV and JSON report generation
- UTC timestamps
- Input validation and error handling
- Automated unit and integration testing

## Requirements

- Python 3.10 or later
- A terminal or command-line environment

No third-party Python packages are required.

The project was developed and tested using Python 3.14.2 in GitHub Codespaces.

## Usage

Run the following command from the project directory:

    python netrecon.py

The application will prompt the user to:

1. Enter a target IP address.
2. Select common or custom ports.
3. Enter custom port numbers, if applicable.
4. Review the scan results and security assessment.
5. Select a report export format.

The current version restricts scanning to loopback addresses.

## Controlled Testing Environment

To create a local HTTP service for testing, run:

    python -m http.server 8080 --bind 127.0.0.1

In a separate terminal, run:

    python netrecon.py

Use the following input:

- Target: 127.0.0.1
- Scan type: Custom ports
- Ports: 21,22,80,443,8080

Stop the test server using Ctrl+C when testing is complete.

## Example Scan Results

    PORT    STATUS    COMMON SERVICE    OBSERVED SERVICE
    ----------------------------------------------------
    21      CLOSED    FTP               Not detected
    22      CLOSED    SSH               Not detected
    80      CLOSED    HTTP              Not detected
    443     CLOSED    HTTPS             Not detected
    8080    OPEN      Alternate HTTP    HTTP

Example security assessment:

    Review priority: MEDIUM
    Port: 8080
    Observed service: HTTP
    HTTP status: 200
    Assessment basis: Observed HTTP response

    Concern:
    An unencrypted HTTP service was observed.

    Recommendation:
    Use HTTPS when transmitting sensitive information
    and review access controls.

## Security Review Priorities

| Priority | Description |
| --- | --- |
| HIGH | Service associated with potentially significant security concerns |
| MEDIUM | Service or configuration that warrants further review |
| LOW | Service associated with lower-priority security concerns |
| INFO | Informational finding requiring verification |

These classifications are review priorities, not confirmed vulnerability ratings or CVSS scores.

## Report Generation

NetRecon supports two report formats:

### CSV

Spreadsheet-compatible reports containing:

- Target IP address
- Scan timestamp
- Port number
- Protocol
- Port status
- Common service
- Observed service
- HTTP response status
- Server header
- Security review priority
- Assessment basis
- Security concerns
- Recommendations

### JSON

Structured reports containing:

- Tool information
- Scan metadata
- Scan statistics
- Security findings summary
- Individual port results
- Service detection evidence
- Security recommendations

Reports are automatically saved in the reports directory using timestamped filenames.


## Sample Reports and Test Results

The following files demonstrate NetRecon's functionality
using a controlled localhost testing environment.

- [Sample CSV Report](examples/sample_report.csv)
- [Sample JSON Report](examples/sample_report.json)
- [Automated Test Results](examples/test_results.txt)

These reports demonstrate TCP port scanning, HTTP service
detection, security assessment, and structured report
generation without scanning external systems.



## Automated Testing

NetRecon includes 23 automated tests:

- 18 unit tests
- 5 integration tests

The unit tests cover:

- Common service identification
- Security assessment rules
- IP address validation
- Port number validation
- Duplicate port removal
- Loopback scanning restrictions
- CSV report generation
- JSON report generation

The integration tests cover:

- Live open port detection
- Live closed port detection
- HTTP service detection
- HTTP detection on a nonstandard port
- Evidence-based security assessment

Run the unit tests:

    python -m unittest test_netrecon -v

Run the integration tests:

    python -m unittest test_integration -v

Run the complete test suite:

    python -m unittest discover -v

Integration tests automatically create and shut down a local HTTP server on port 12345. This port must be available before running the tests.

## Project Structure

    NetRecon/
    |-- netrecon.py
    |-- test_netrecon.py
    |-- test_integration.py
    |-- README.md
    |-- .gitignore
    |-- reports/

## Technical Concepts

This project demonstrates the application of:

- TCP/IP networking
- Python socket programming
- Network reconnaissance
- HTTP protocol communication
- Service identification
- Security assessment
- Defensive security recommendations
- Exception handling
- Data serialization
- Automated report generation
- Unit testing
- Integration testing
- Version control

## Current Limitations

- Scanning is restricted to loopback addresses.
- Only TCP scanning is supported.
- Active HTTP detection is limited to ports 80, 8000, 8080, and 12345.
- Other service names are based on common port associations.
- Service headers are server-reported and may not accurately identify the underlying software.
- The tool does not perform vulnerability exploitation.
- Security review priorities are not confirmed vulnerabilities.
- Localhost scan results do not establish external network exposure.

## Potential Future Enhancements

- Configurable connection timeouts
- Additional protocol detection
- TLS certificate inspection
- Command-line arguments
- HTML report generation
- Historical scan comparison
- Configurable security assessment rules
- Expanded automated test coverage

## Ethical Use

NetRecon is intended for educational purposes, controlled security testing, and defensive cybersecurity research.

Users must obtain appropriate authorization before conducting security assessments against systems they do not own or administer.

## Author

Jennifer Kinsey

- M.S. Cybersecurity and Information Assurance
- M.S. Digital Forensics
- B.S. Information Technology
- Certified Ethical Hacker (CEH)

## Acknowledgments

Developed as a hands-on cybersecurity and Python programming project with AI-assisted debugging, and documentation.

## License

License information will be provided with the final release.
