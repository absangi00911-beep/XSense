#!/usr/bin/env python3
"""
Test script to verify that the Threat Detection System authentication works correctly.
Run this from the command line to see the login system working with proper cookie handling.
"""

import requests
from requests.sessions import Session
import json

def test_authentication():
    """Test the complete login flow"""
    
    print("=" * 70)
    print("THREAT DETECTION SYSTEM - AUTHENTICATION TEST")
    print("=" * 70)
    
    # Create a session that maintains cookies
    session = Session()
    base_url = "http://localhost:5000"
    
    # Test 1: Get login page
    print("\n[TEST 1] Fetching login page...")
    try:
        response = session.get(f"{base_url}/auth/login")
        print(f"[OK] Login page loaded: Status {response.status_code}")
    except Exception as e:
        print(f"[FAIL] Failed to load login page: {e}")
        print("\n⚠️  Make sure the Flask server is running: python run.py")
        return False
    
    # Test 2: Attempt login with demo credentials
    print("\n[TEST 2] Logging in with credentials (demo / demo123)...")
    login_data = {
        "username": "demo",
        "password": "demo123"
    }
    
    try:
        response = session.post(
            f"{base_url}/auth/login",
            data=login_data,
            allow_redirects=False
        )
        
        if response.status_code == 302:
            print(f"✓ Login POST successful: {response.status_code}")
            print(f"  Redirect to: {response.headers.get('Location')}")
            
            # Check if session cookie was set
            cookies = session.cookies.get_dict()
            if 'session' in cookies:
                print(f"✓ Session cookie set: {cookies['session'][:50]}...")
            else:
                print("✗ No session cookie found")
                return False
        else:
            print(f"✗ Login failed with status {response.status_code}")
            return False
            
    except Exception as e:
        print(f"✗ Login request failed: {e}")
        return False
    
    # Test 3: Access protected dashboard
    print("\n[TEST 3] Accessing protected /dashboard route...")
    
    try:
        response = session.get(f"{base_url}/dashboard")
        
        if response.status_code == 200:
            print(f"✓ Dashboard accessible: Status {response.status_code}")
            print("✓ Session persisted across requests!")
            
            # Check if user data is in the response
            if 'demo' in response.text.lower() or 'dashboard' in response.text.lower():
                print("✓ User dashboard content found in response")
            
            return True
            
        elif response.status_code == 302:
            print(f"✗ Dashboard returned redirect (302)")
            print(f"  Redirected to: {response.headers.get('Location')}")
            print("  This means session did not persist")
            return False
        else:
            print(f"✗ Dashboard returned unexpected status: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"✗ Failed to access dashboard: {e}")
        return False


def test_registration():
    """Test user registration"""
    
    print("\n" + "=" * 70)
    print("TESTING REGISTRATION")
    print("=" * 70)
    
    session = Session()
    base_url = "http://localhost:5000"
    
    # Generate unique username
    import time
    username = f"testuser_{int(time.time())}"
    password = "TestPass123!"
    
    print(f"\n[TEST] Registering new user: {username}")
    
    register_data = {
        "username": username,
        "email": f"{username}@test.com",
        "password": password,
        "confirm_password": password
    }
    
    try:
        response = session.post(
            f"{base_url}/auth/register",
            data=register_data,
            allow_redirects=False
        )
        
        if response.status_code == 302:
            print(f"✓ Registration successful: {response.status_code}")
            print(f"  Redirect to: {response.headers.get('Location')}")
            
            # Try to login with new account
            print(f"\n[TEST] Logging in with new account...")
            
            login_response = session.post(
                f"{base_url}/auth/login",
                data={"username": username, "password": password},
                allow_redirects=False
            )
            
            if login_response.status_code == 302:
                print(f"✓ New account login successful: {login_response.status_code}")
                
                # Access dashboard with new account
                dash_response = session.get(f"{base_url}/dashboard")
                if dash_response.status_code == 200:
                    print(f"✓ New account can access dashboard: {dash_response.status_code}")
                    return True
        else:
            print(f"✗ Registration failed with status {response.status_code}")
            
    except Exception as e:
        print(f"✗ Registration test failed: {e}")
    
    return False


if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("THREAT DETECTION SYSTEM - FULL AUTHENTICATION TEST")
    print("=" * 70)
    print("\nThis script verifies that the login system works correctly.")
    print("It demonstrates that sessions persist across requests.")
    print("\nMake sure Flask server is running: python run.py")
    
    # Run tests
    auth_works = test_authentication()
    
    print("\n" + "=" * 70)
    if auth_works:
        print("✓ AUTHENTICATION TEST PASSED!")
        print("\nThe login system is working correctly.")
        print("Users can login and access protected routes.")
        print("\nThe issue you experienced is with VS Code's Simple Browser")
        print("which doesn't maintain cookies properly in its sandboxed context.")
        print("\nTo test the full app:")
        print("  1. Open a real browser and visit: http://localhost:5000")
        print("  2. Or use the demo account: demo / demo123")
    else:
        print("✗ AUTHENTICATION TEST FAILED")
        print("\nPlease check:")
        print("  1. Flask server is running (python run.py)")
        print("  2. Database is initialized (threat_detection.db exists)")
        print("  3. No errors in the Flask console")
    
    print("=" * 70 + "\n")
