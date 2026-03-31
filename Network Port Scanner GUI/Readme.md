# Network Port Scanner GUI

A simple, fast, and user-friendly network port scanner with a Tkinter-based graphical interface. Scan a range of ports on any host to quickly identify open ports and common services.

## Features

- **Easy-to-use GUI:** Minimal, intuitive interface for entering target, port range, and viewing results.
- **Fast concurrent scanning:** Uses multithreading for rapid port scanning.
- **Service detection:** Identifies common services (HTTP, SSH, FTP, etc.) on open ports.
- **Progress tracking:** Real-time progress bar, status updates, and elapsed time display.
- **Result management:** Save open port results to a file for later reference.
- **Cross-platform:** Works on Windows, macOS, and Linux (Python + Tkinter required).

## Requirements

- Python 3.6 or higher
- Tkinter (usually included with Python)

## How to Run

1. **Clone or download this repository.**
2. Open a terminal in the project directory.
3. Run:
   ```bash
   python portscanergui.py
   ```

## Usage

1. Enter the target IP address or hostname.
2. Specify the start and end port (default: 1–1024).
3. Click **Start Scan**.
4. View open ports and their services in real time.
5. Click **Save Results** to export findings.

## Notes

- Only standard Python libraries are used (no external dependencies).
- For large port ranges, scanning may take longer depending on network and system performance.
- The list of common services is basic; you can extend it in the code.
