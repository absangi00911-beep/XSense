#!/usr/bin/env python3
"""Test script to verify authentication works with proper cookie handling."""

import requests
from requests.sessions import Session

def test_authentication():
    """Test the complete login flow"""
    print("=" * 70)
    print("THREAT DETECTION SYSTEM - AUTHENTICATION TEST")
    print("=" * 70)
    
    session = Session()
    base_url = "http://localhost:5000"
    
    print("\n[TEST 1] Fetching login page...")
    try:
        response = session.get(f"{base_url}/auth/login")
        print(f"[OK] Login page loaded: Status {response.status_code}")
    except Exception as e:
        print(f"[FAIL] Failed to load login page: {e}")
        return False
    
    print("\n[TEST 2] Logging in with credentials (demo / demo123)...")
    login_data = {"username": "demo", "password": "demo123"}
    
    try:
        response = session.post(f"{base_url}/auth/login", data=login_data, allow_redirects=False)
        
        if response.status_code == 302:
            print(f"[OK] Login POST successful: Status {response.status_code}")
            if 'session' in session.cookies.get_dict():
                print("[OK] Session cookie set")
            else:
                print("[FAIL] No session cookie found")
                return False
        else:
            print(f"[FAIL] Login failed: Status {response.status_code}")
            return False
    except Exception as e:
        print(f"[FAIL] Login request failed: {e}")
        return False
    
    print("\n[TEST 3] Accessing protected /dashboard route...")
    try:
        response = session.get(f"{base_url}/dashboard")
        if response.status_code == 200:
            print(f"[OK] Dashboard accessible: Status {response.status_code}")
            print("[OK] SESSION PERSISTED - TEST PASSED!")
            return True
        elif response.status_code == 302:
            print(f"[FAIL] Dashboard redirected (session did not persist)")
            return False
    except Exception as e:
        print(f"[FAIL] Failed to access dashboard: {e}")
        return False

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("THREAT DETECTION SYSTEM - AUTHENTICATION TEST")
    print("=" * 70)
    
    result = test_authentication()
    
    print("\n" + "=" * 70)
    if result:
        print("[PASS] AUTHENTICATION SYSTEM WORKS!")
        print("\nThe login system is fully functional.")
        print("Test this in a real browser by visiting: http://localhost:5000")
    else:
        print("[FAIL] AUTHENTICATION SYSTEM FAILED")
        print("\nMake sure Flask server is running: python run.py")
    print("=" * 70)
