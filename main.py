import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature

# ==========================================
# 1. Cryptographic Core Functions
# ==========================================

def generate_university_keys():
    """Generate 2048-bit RSA Key Pair"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def sign_diploma(university_private_key, diploma_data: str):
    """Hash data using SHA-256 and sign it using RSA-PSS"""
    diploma_bytes = diploma_data.encode('utf-8')
    signature = university_private_key.sign(
        diploma_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def verify_diploma(university_public_key, diploma_data: str, signature):
    """Verify signature validity and data integrity"""
    diploma_bytes = diploma_data.encode('utf-8')
    try:
        university_public_key.verify(
            signature,
            diploma_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False

# ==========================================
# 2. Interactive System Demo (CLI)
# ==========================================

def run_demo():
    print("====================================================")
    print("  Welcome to Secure Digital Diploma System (RSA) ")
    print("====================================================")
    
    # 1. Generate Legitimate UQU Keys
    print("[*] Generating genuine UQU University Keys (RSA 2048-bit)...")
    uqu_private_key, uqu_public_key = generate_university_keys()
    print("[+] UQU Keys Generated Successfully!\n")
    
    print("--- Step 1: Issuing a Genuine Diploma ---")
    student_name = input("Enter Student Name: ")
    gpa = input("Enter GPA (e.g., 4.00): ")
    major = input("Enter Major: ")
    
    diploma_data = f"Name: {student_name}\nMajor: {major}\nGPA: {gpa}\nUniversity: UQU"
    
    # Sign with genuine UQU Private Key
    genuine_signature = sign_diploma(uqu_private_key, diploma_data)
    print("\n[+] SHA-256 Hash Computed & Signed with Genuine UQU Private Key!")
    print(f"[+] Genuine Signature (Hex): {genuine_signature.hex()[:30]}...\n")
    
    while True:
        print("----------------------------------------------------")
        print("Choose a Verification Scenario to Test:")
        print("1. Verify genuine certificate using genuine UQU Public Key.")
        print("2. Test Data Tampering Attack (Modify GPA on genuine certificate).")
        print("3. Test Identity Impersonation (Certificate signed by an untrusted entity).")
        print("4. Exit Program.")
        print("----------------------------------------------------")
        
        choice = input("Enter choice (1, 2, 3 or 4): ")
        
        if choice == '1':
            print("\n[*] Verifying genuine document with correct UQU Public Key...")
            is_valid = verify_diploma(uqu_public_key, diploma_data, genuine_signature)
            if is_valid:
                print("Result: [PASS ✅] Certificate is authentic and untampered!")
            else:
                print("Result: [FAIL ❌] Invalid Signature!")
                
        elif choice == '2':
            print("\n--- Scenario: Data Tampering Attack ---")
            fake_gpa = input("Enter forged GPA (e.g., 4.95): ")
            tampered_diploma = f"Name: {student_name}\nMajor: {major}\nGPA: {fake_gpa}\nUniversity: UQU"
            
            print("[*] Verifying modified document with original UQU Public Key...")
            is_valid = verify_diploma(uqu_public_key, tampered_diploma, genuine_signature)
            if is_valid:
                print("Result: [FAIL] System failed to detect tampering!")
            else:
                print("Result: [PASS Detection 🛡️] Success! Tampering detected, certificate rejected (Hash mismatch).")
                
        elif choice == '3':
            print("\n--- Scenario: Identity Impersonation Attack (Untrusted Source) ---")
            print("[*] Generating keys for a Fake / Untrusted Entity...")
            fake_private_key, _ = generate_university_keys()
            
            print("[*] Untrusted entity is signing the certificate using their own Private Key...")
            forged_signature = sign_diploma(fake_private_key, diploma_data)
            
            print("[*] Employer attempts to verify this certificate using the genuine UQU Public Key...")
            is_valid = verify_diploma(uqu_public_key, diploma_data, forged_signature)
            
            if is_valid:
                print("Result: [FAIL] Security flaw! System accepted a signature from an untrusted entity.")
            else:
                print("Result: [PASS Detection 🔐] Success! Authentication Verified.")
                print("        Certificate REJECTED because it was not signed by UQU's Private Key.")
                print("        This proves the certificate comes from an untrusted source.")
                
        elif choice == '4':
            print("\nExiting. Good luck with your project defense!")
            break
        else:
            print("\n[!] Invalid choice, please select 1, 2, 3, or 4.")

if __name__ == "__main__":
    run_demo()
