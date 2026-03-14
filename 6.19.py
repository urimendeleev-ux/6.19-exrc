from scapy.layers.inet import IP, TCP, sr1
import logging
"""
Author name: Uri Mendeleev

Date: 14.3.2026

Program Name: 6.19

Description: The program scans
all of the ports in a computer
with a certain ip (that the program
receives from the user) and prints
all of the open ports.
"""

TIMEOUT_SEC = 0.5
START_PORT = 20
END_PORT = 1024


def scan_ports(ip_address):
    logging.info(f"Connected. Starting scan on ip: {ip_address}")
    for port in range(START_PORT, END_PORT + 1):
        syn_packet = IP(dst=ip_address) / TCP(dport=port, flags='S')
        response = sr1(syn_packet, timeout=TIMEOUT_SEC, verbose=0)
        if response and response.haslayer(TCP) and response[TCP].flags == 'SA':
            logging.info(f"Port {port} is open")
            print(f"Port {port} is open")

    logging.info("Scan completed successfully")
    print("Finished scanning")


if __name__ == "__main__":
    logging.basicConfig(filename="4+.log", level=logging.INFO, format="%(asctime)s - %(message)s")
    target_ip = input("Input IP address: ")
    scan_ports(target_ip)