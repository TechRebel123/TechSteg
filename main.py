#!/usr/bin/env python3

import os
import sys
import getpass
from pathlib import Path

from stego import crypto_utils
from stego import image_stego
from stego import audio_stego
from stego import video_stego
from stego import network_stego

PROJECT_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = PROJECT_DIR / "output"
EXTRACTED_DIR = PROJECT_DIR / "extracted"

def managed_path(directory: Path, requested_name: str, default_name: str, forced_extension=None) -> str:
    """Place a user-chosen filename inside a managed folder without overwriting files."""
    requested_name = (requested_name or default_name).strip().strip("\"").strip("'")
    filename = requested_name.replace("\\", "/").rsplit("/", 1)[-1] or default_name
    path = Path(filename)
    if forced_extension:
        path = path.with_suffix(forced_extension)
    elif not path.suffix:
        path = path.with_suffix(Path(default_name).suffix)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / path.name
    counter = 1
    while destination.exists():
        destination = directory / f"{path.stem}_{counter}{path.suffix}"
        counter += 1
    return str(destination)


# --------------------------------------------------------------------------
# small input helpers
# --------------------------------------------------------------------------

def ask(prompt, default=None):
    suffix = f" [{default}]" if default is not None else ""
    val = input(f"{prompt}{suffix}: ").strip()
    return val if val else default


def ask_yes_no(prompt, default_yes=False):
    d = "Y/n" if default_yes else "y/N"
    val = input(f"{prompt} ({d}): ").strip().lower()
    if not val:
        return default_yes
    return val.startswith("y")


def ask_path(prompt, must_exist=True):
    while True:
        path = input(f"{prompt}: ").strip().strip('"').strip("'")
        if not path:
            print("  Please enter a path.")
            continue
        if must_exist and not os.path.isfile(path):
            print(f"  File not found: {path}")
            continue
        return path


def get_secret_data():
    """Ask whether the user wants to hide a typed message or a file's contents."""
    choice = ask("Hide (1) a typed message or (2) a file's contents?", "1")
    if choice == "2":
        file_path = ask_path("Path of the file to embed")
        with open(file_path, "rb") as f:
            data = f.read()
        print(f"  Loaded {len(data)} bytes from {file_path}")
        return data
    else:
        msg = input("Enter the secret message: ")
        return msg.encode("utf-8")


def maybe_encrypt(data: bytes):
    if ask_yes_no("Encrypt this data with a password before embedding?", default_yes=True):
        password = getpass.getpass("Enter password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("  Passwords did not match. Proceeding WITHOUT encryption.")
            return data, False
        return crypto_utils.encrypt(data, password), True
    return data, False


def maybe_decrypt(data: bytes, encrypted: bool):
    if not encrypted:
        return data
    password = getpass.getpass("This payload is encrypted. Enter password: ")
    return crypto_utils.decrypt(data, password)


def save_extracted(data: bytes):
    if ask_yes_no("Try to show the recovered data as text?", default_yes=True):
        try:
            print("\n----- Recovered message -----")
            print(data.decode("utf-8"))
            print("------------------------------\n")
        except UnicodeDecodeError:
            print("  (Not valid UTF-8 text -- saving to a file instead.)")
        else:
            if not ask_yes_no("Also save the recovered bytes to a file?", default_yes=False):
                return
    requested = ask("Recovered file name", "recovered_output.bin")
    out_path = managed_path(EXTRACTED_DIR, requested, "recovered_output.bin")
    with open(out_path, "wb") as f:
        f.write(data)
    print(f"  Saved {len(data)} bytes to {out_path}")


# --------------------------------------------------------------------------
# channel handlers
# --------------------------------------------------------------------------

def handle_image():
    action = ask("Embed (e) or extract (x)?", "e").lower()
    if action.startswith("e"):
        cover = ask_path("Path to the cover image (JPG/JPEG recommended; PNG/BMP also supported)")
        requested = ask("Output image file name", "stego_output.jpg")
        output = managed_path(OUTPUT_DIR, requested, "stego_output.jpg")
        secret = get_secret_data()
        if os.path.splitext(output)[1].lower() in (".jpg", ".jpeg"):
            print("  Image capacity: JPEG metadata storage (not limited by pixel count)")
        else:
            print(f"  Image capacity: {image_stego.capacity_bytes(cover)} bytes")
        data, encrypted = maybe_encrypt(secret)
        n = image_stego.embed(cover, output, data, encrypted)
        print(f"Done. Wrote {n} payload bytes into {output}")
    else:
        stego_file = ask_path("Path to the stego JPG/PNG/BMP image")
        data, encrypted = image_stego.extract(stego_file)
        data = maybe_decrypt(data, encrypted)
        save_extracted(data)


def handle_audio():
    action = ask("Embed (e) or extract (x)?", "e").lower()
    if action.startswith("e"):
        cover = ask_path("Path to the cover audio (.mp3 recommended; PCM .wav also supported)")
        default_name = "stego_output.mp3" if audio_stego.is_mp3(cover) else "stego_output.wav"
        requested = ask("Output audio file name", default_name)
        output = managed_path(OUTPUT_DIR, requested, default_name,
                              ".mp3" if audio_stego.is_mp3(cover) else ".wav")
        secret = get_secret_data()
        print(f"  Audio capacity: {audio_stego.capacity_bytes(cover)} bytes")
        data, encrypted = maybe_encrypt(secret)
        n = audio_stego.embed(cover, output, data, encrypted)
        print(f"Done. Wrote {n} payload bytes into {output}")
    else:
        stego_file = ask_path("Path to the stego MP3/WAV file")
        data, encrypted = audio_stego.extract(stego_file)
        data = maybe_decrypt(data, encrypted)
        save_extracted(data)


def handle_video():
    action = ask("Embed (e) or extract (x)?", "e").lower()
    if action.startswith("e"):
        cover = ask_path("Path to the cover video (.mp4 recommended; lossless .avi also supported)")
        default_name = "stego_output.mp4" if video_stego.is_mp4(cover) else "stego_output.avi"
        requested = ask("Output video file name", default_name)
        output = managed_path(OUTPUT_DIR, requested, default_name,
                              ".mp4" if video_stego.is_mp4(cover) else ".avi")
        secret = get_secret_data()
        data, encrypted = maybe_encrypt(secret)
        n = video_stego.embed(cover, output, data, encrypted)
        print(f"Done. Wrote {n} payload bytes into {output}")
    else:
        stego_file = ask_path("Path to the stego MP4/AVI video")
        data, encrypted = video_stego.extract(stego_file)
        data = maybe_decrypt(data, encrypted)
        save_extracted(data)




def handle_network():
    import subprocess
    import json
    import re

    print("\n--- Network Steganography ---")

    action = ask("Send (s) or receive (r)?", "s").lower()

    if action.startswith("s"):
        dst_ip = ask("Destination IP address")
        secret = get_secret_data()
        data, encrypted = maybe_encrypt(secret)

        delay = float(ask("Delay between packets in seconds", "0.05"))

        n = network_stego.send_covert(
            dst_ip,
            data,
            encrypted,
            inter_packet_delay=delay
        )

        print(f"Sent {n} packets to {dst_ip}")

    elif action.startswith("r"):
        timeout = float(ask("How many seconds to listen for", "15"))

        print("\n--- Available Network Interfaces ---\n")

        try:
            from scapy.all import get_if_list
            interfaces = get_if_list()
        except Exception as e:
            print(f"[ERROR] Could not retrieve interfaces: {e}")
            return

        if not interfaces:
            print("No network interfaces detected.")
            return

        # Retrieve readable Windows adapter information
        adapters = {}

        try:
            result = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-NetAdapter -IncludeHidden | "
                    "Select-Object Name, InterfaceDescription, "
                    "InterfaceGuid, Status | ConvertTo-Json -Compress"
                ],
                capture_output=True,
                text=True,
                timeout=10
            )

            if result.returncode == 0 and result.stdout.strip():
                adapter_data = json.loads(result.stdout)

                if isinstance(adapter_data, dict):
                    adapter_data = [adapter_data]

                for adapter in adapter_data:
                    guid = str(
                        adapter.get("InterfaceGuid", "")
                    ).strip().strip("{}").lower()

                    if guid:
                        adapters[guid] = adapter

        except Exception:
            pass

        # Match Scapy interfaces to Windows adapter names
        friendly_interfaces = []

        for interface in interfaces:
            if "loopback" in interface.lower():
                friendly_name = "Loopback (localhost)"
            else:
                match = re.search(
                    r"\{([0-9a-fA-F-]{36})\}",
                    interface
                )

                if match:
                    guid = match.group(1).lower()
                    adapter = adapters.get(guid)

                    if adapter:
                        friendly_name = adapter.get(
                            "Name",
                            adapter.get("InterfaceDescription", "Unknown")
                        )

                        status = adapter.get("Status", "Unknown")
                        friendly_name += f" [{status}]"
                    else:
                        friendly_name = "Unknown adapter"
                else:
                    friendly_name = interface

            friendly_interfaces.append(
                (friendly_name, interface)
            )

        # Display friendly names
        for i, (name, device) in enumerate(
            friendly_interfaces, start=1
        ):
            print(f" [{i}] {name}")

        print(" [0] Use Scapy default interface")

        # Ask user to select an interface
        while True:
            choice = input(
                "\nSelect network interface (enter number): "
            ).strip()

            if choice == "0":
                iface = None
                break

            if choice.isdigit() and 1 <= int(choice) <= len(
                friendly_interfaces
            ):
                selected = friendly_interfaces[int(choice) - 1]
                iface = selected[1]

                print(f"\nSelected: {selected[0]}")
                break

            print("Invalid selection. Please enter a valid number.")

        print(f"\nListening for {timeout} seconds...")
        print("Only authorized network traffic should be monitored.\n")

        try:
            data, encrypted = network_stego.receive_covert(
                timeout=timeout,
                iface=iface
            )

            data = maybe_decrypt(data, encrypted)
            save_extracted(data)

        except Exception as e:
            print(f"\n[ERROR] Network capture failed: {e}")

    else:
        print("Invalid action. Choose 's' or 'r'.")




# --------------------------------------------------------------------------
# main menu
# --------------------------------------------------------------------------

MENU = """
=========================================
  Multi-Channel Steganography Toolkit
=========================================
 1) Image steganography   (JPG/JPEG metadata; PNG/BMP legacy)
 2) Audio steganography    (MP3 metadata; WAV legacy)
 3) Video steganography    (MP4 metadata; AVI legacy)
 4) Network steganography  (ICMP IP-ID covert channel)
 5) Quit
-----------------------------------------
"""


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)
    print(f"  Stego outputs: {OUTPUT_DIR}")
    print(f"  Extracted files: {EXTRACTED_DIR}")
    while True:
        print(MENU)
        choice = ask("Choose an option", "5")
        try:
            if choice == "1":
                handle_image()
            elif choice == "2":
                handle_audio()
            elif choice == "3":
                handle_video()
            elif choice == "4":
                handle_network()
            elif choice == "5" or choice.lower().startswith("q"):
                print("Goodbye.")
                sys.exit(0)
            else:
                print("Unrecognized option.")
        except Exception as e:
            print(f"\n[ERROR] {e}\n")


if __name__ == "__main__":
    main()
