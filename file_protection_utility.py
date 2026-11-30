import base64
import hashlib
import os


def derive_key(password: str, length: int) -> bytes:
    """Derive a repeating byte key stream from a user password."""
    key_hash = hashlib.sha256(password.encode("utf-8")).digest()
    return (key_hash * (length // len(key_hash) + 1))[:length]


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Apply symmetric XOR transformation to data bytes."""
    return bytes(d ^ k for d, k in zip(data, key))


def protect_file(file_path: str, password: str) -> str:
    """Convert file content into a password-protected encoded format."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(file_path, "rb") as f:
        raw_data = f.read()

    key = derive_key(password, len(raw_data))
    encrypted_data = xor_bytes(raw_data, key)
    encoded_data = base64.b64encode(encrypted_data)

    protected_path = file_path + ".protected"
    with open(protected_path, "wb") as f:
        f.write(encoded_data)

    return protected_path


def restore_file(protected_path: str, password: str) -> str:
    """Restore a protected file back to its original content."""
    if not os.path.isfile(protected_path):
        raise FileNotFoundError(f"Protected file not found: {protected_path}")

    with open(protected_path, "rb") as f:
        encoded_data = f.read()

    encrypted_data = base64.b64decode(encoded_data)
    key = derive_key(password, len(encrypted_data))
    restored_data = xor_bytes(encrypted_data, key)

    if protected_path.endswith(".protected"):
        restored_path = protected_path[: -len(".protected")]
        base, ext = os.path.splitext(restored_path)
        restored_path = f"{base}_restored{ext}"
    else:
        restored_path = protected_path + ".restored"

    with open(restored_path, "wb") as f:
        f.write(restored_data)

    return restored_path


def main():
    print("--- File Protection Utility ---")
    print("1. Protect (Encrypt) a File")
    print("2. Restore (Decrypt) a File")
    choice = input("Select an option (1 or 2): ").strip()

    if choice == "1":
        path = input("Enter the path of the file to protect: ").strip()
        password = input("Create a protection password: ").strip()
        try:
            out_file = protect_file(path, password)
            print(f"Success! Protected file saved as: {out_file}")
        except Exception as e:
            print(f"Error: {e}")

    elif choice == "2":
        path = input("Enter the path of the '.protected' file: ").strip()
        password = input("Enter the protection password: ").strip()
        try:
            out_file = restore_file(path, password)
            print(f"Success! Restored file saved as: {out_file}")
        except Exception as e:
            print(f"Error: {e}")

    else:
        print("Invalid choice. Please enter 1 or 2.")


if __name__ == "__main__":
    main()
