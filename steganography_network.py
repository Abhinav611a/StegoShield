from scapy.all import send, sniff, IP, ICMP
from encryption_handler import encrypt_message, decrypt_message
from utils import message_to_bin, bin_to_message, TERMINATOR
import time


def send_covert_message(source_ip, destination_ip, message, password, delay=0.01):
    """
    Send a hidden message using the IP ID field of ICMP packets.
    :param source_ip: str - source IP address
    :param destination_ip: str - destination IP address
    :param message: str - plaintext message
    :param password: str - encryption password
    :param delay: float - delay between packets (seconds)
    :return: bool
    """
    encrypted_msg = encrypt_message(message, password)
    if not encrypted_msg:
        print("❌ Encryption failed")
        return False

    payload_bin = message_to_bin(encrypted_msg + TERMINATOR)

    print(f"⏳ Sending covert message ({len(payload_bin)} bits)...")
    for i in range(0, len(payload_bin), 16):
        chunk = payload_bin[i:i+16].ljust(16, '0')  # pad to 16 bits
        ip_id = int(chunk, 2)
        packet = IP(src=source_ip, dst=destination_ip, id=ip_id)/ICMP()
        send(packet, verbose=0)
        time.sleep(delay)

    print("✅ Message sent successfully")
    return True


def sniff_covert_message(interface, sender_ip, password=None, max_packets=500, timeout=10):
    """
    Sniff network traffic and extract hidden messages from IP ID field.
    :param interface: str - network interface to sniff on
    :param sender_ip: str - IP of the sender
    :param password: str - decryption password (optional)
    :param max_packets: int - max packets to sniff
    :param timeout: int - seconds to wait for packets
    :return: str - decrypted message (if password) or raw hidden message
    """
    print(f"⏳ Sniffing packets from {sender_ip} on {interface}...")

    captured = sniff(iface=interface, filter=f"host {sender_ip}", count=max_packets, timeout=timeout)

    binary_data = ''
    for pkt in captured:
        if IP in pkt and pkt[IP].src == sender_ip:
            binary_data += bin(pkt[IP].id)[2:].zfill(16)

    if TERMINATOR not in bin_to_message(binary_data):
        print("❌ No hidden message found")
        return ''

    raw_msg = bin_to_message(binary_data).split(TERMINATOR)[0]

    if password:
        decrypted_msg = decrypt_message(raw_msg, password)
        if decrypted_msg is None:
            print("❌ Decryption failed, wrong password or corrupted data")
            return raw_msg
        return decrypted_msg

    return raw_msg


if __name__ == "__main__":
    # Example usage
    src_ip = "192.168.1.10"
    dst_ip = "192.168.1.20"
    pwd = "1234"
    msg = "Hello over covert network!"

    # Send message
    send_covert_message(src_ip, dst_ip, msg, pwd)

    # Sniff message
    received = sniff_covert_message("eth0", src_ip, password=pwd)
    print(f"🔍 Received: {received}")