import password_hasher

def test_hash_password():
    print("======================Testing hash_password function======================")
    
    # Basic password hashing
    password1 = "my_secure_password"
    hashed1 = password_hasher.hash_password(password1)
    print(f"Password: {password1}")
    print(f"Hashed: {hashed1}")
    assert hashed1.startswith("$argon2id"), "Hash should start with $argon2id"
    
    # Different password produces different hash
    password2 = "another_password"
    hashed2 = password_hasher.hash_password(password2)
    assert hashed1 != hashed2, "Different passwords should produce different hashes"
    
    # Same password produces different hash each time
    hashed3 = password_hasher.hash_password(password1)
    assert hashed1 != hashed3, "Same password should produce different hashes"
    
    print("\nAll hash_password tests passed successfully\n")
    return hashed1, password1


def test_verify_password():
    print("======================Testing verify_password function======================")
    
    # Verify correct password
    password = "my_secure_password"
    hashed = password_hasher.hash_password(password)
    is_valid = password_hasher.verify_password(password, hashed)
    print(f"Password: {password}")
    print(f"Hash: {hashed}")
    print(f"Is valid: {is_valid}")
    assert is_valid == True, "Correct password should verify as True"
    
    # Verify wrong password
    wrong_password = "wrong_password"
    is_valid_wrong = password_hasher.verify_password(wrong_password, hashed)
    assert is_valid_wrong == False, "Wrong password should verify as False"
    
    # Verify with empty password
    is_valid_empty = password_hasher.verify_password("", hashed)
    assert is_valid_empty == False, "Empty password should verify as False"
    
    # Verify with different hash of same password
    hashed2 = password_hasher.hash_password(password)
    is_valid_different_hash = password_hasher.verify_password(password, hashed2)
    assert is_valid_different_hash == True, "Different hash of same password should verify as True"
    
    print("\nAll verify_password tests passed successfully\n")


def test_integration():
    print("======================Integration test: Complete workflow======================")
    
    test_passwords = [
        "qwerty123",
        "P@ssw0rd!123",
        "наукма_могиляночка123",
        "1234567890",
        "a" * 100,
    ]
    
    for password in test_passwords:
        hashed = password_hasher.hash_password(password)
        is_valid = password_hasher.verify_password(password, hashed)
        assert is_valid == True, f"Password '{password}...' should verify correctly"
        print(f"Password '{password}...' hashed and verified successfully")
    
    print("\nAll integration tests passed successfully\n")


def main():
    print("======================Password Hasher Module Test Suite======================\n")
    
    try:
        # Test hash_password function
        hashed, password = test_hash_password()
        
        # Test verify_password function
        test_verify_password()
        
        # Integration tests
        test_integration()
        
        print("======================All tests passed successfully!======================")
        
    except AssertionError as e:
        print(f"\nTest failed: {e}")
        return 1
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())

