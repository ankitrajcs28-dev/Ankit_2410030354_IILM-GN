import re

def validate_registration(email, password, User):
    errors = {
        "email": [],
        "password": []
    }

    # ------------------------
    # Email Format Validation
    # ------------------------
    email_pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    if not re.match(email_pattern, email):
        errors["email"].append("Invalid email format.")

    # ------------------------
    # Duplicate Email Check
    # ------------------------
    if User.query.filter_by(username=email).first():
        errors["email"].append("Email already registered.")

    # ------------------------
    # Password Validation (Level 3)
    # ------------------------

    if len(password) < 8:
        errors["password"].append("Password must be at least 8 characters long.")

    if not re.search(r'[A-Z]', password):
        errors["password"].append("Password must contain at least one uppercase letter.")

    if not re.search(r'[a-z]', password):
        errors["password"].append("Password must contain at least one lowercase letter.")

    if not re.search(r'[0-9]', password):
        errors["password"].append("Password must contain at least one digit.")

    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]', password):
        errors["password"].append("Password must contain at least one special character.")

    if email.lower() in password.lower():
        errors["password"].append("Password cannot contain your email.")

    return errors
