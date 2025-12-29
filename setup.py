#!/usr/bin/env python
"""
Quick start script to initialize and test the application
"""
import os
import sys

def setup_environment():
    """Setup environment variables"""
    if not os.path.exists('.env'):
        print("Creating .env file from template...")
        with open('.env.example', 'r') as src, open('.env', 'w') as dst:
            dst.write(src.read())
        print("✓ .env file created. Please update it with your API keys.")
    else:
        print("✓ .env file already exists")

def create_database():
    """Create database and tables"""
    print("\nInitializing database...")
    try:
        from app import create_app, db
        app = create_app()
        with app.app_context():
            db.create_all()
            print("✓ Database initialized successfully")
            
            # Create upload folder
            os.makedirs('uploads', exist_ok=True)
            print("✓ Upload folder created")
            
    except Exception as e:
        print(f"✗ Error initializing database: {e}")
        return False
    
    return True

def create_demo_user():
    """Create a demo user for testing"""
    print("\nCreating demo user...")
    try:
        from app import create_app, db
        from app.models import User
        
        app = create_app()
        with app.app_context():
            # Check if user already exists
            if User.query.filter_by(username='demo').first():
                print("✓ Demo user already exists")
                return True
            
            # Create demo user
            demo_user = User(
                username='demo',
                email='demo@example.com',
                role='user'
            )
            demo_user.set_password('demo123')
            
            db.session.add(demo_user)
            db.session.commit()
            
            print("✓ Demo user created")
            print("  Username: demo")
            print("  Password: demo123")
            
    except Exception as e:
        print(f"✗ Error creating demo user: {e}")
        return False
    
    return True

def main():
    """Main setup routine"""
    print("=" * 50)
    print("Enhanced Intelligent Threat Detection System")
    print("Initialization Script")
    print("=" * 50)
    
    # Setup environment
    setup_environment()
    
    # Create database
    if not create_database():
        sys.exit(1)
    
    # Create demo user
    if not create_demo_user():
        sys.exit(1)
    
    print("\n" + "=" * 50)
    print("✓ Setup completed successfully!")
    print("=" * 50)
    print("\nTo start the application, run:")
    print("  python run.py")
    print("\nApplication will be available at:")
    print("  http://localhost:5000")
    print("\nDemo credentials:")
    print("  Username: demo")
    print("  Password: demo123")
    print("=" * 50)

if __name__ == '__main__':
    main()
