"""
Setup configuration for Entra ID Security Tester

Install in development mode:
    pip install -e .

Install for production:
    pip install .
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text(encoding="utf-8") if readme_file.exists() else ""

# Read requirements
requirements_file = Path(__file__).parent / "requirements.txt"
requirements = []
if requirements_file.exists():
    with open(requirements_file, 'r') as f:
        requirements = [
            line.strip() 
            for line in f 
            if line.strip() and not line.startswith('#')
        ]

setup(
    name="entra-security-tester",
    version="1.0.0",
    author="Security Testing Framework",
    author_email="security@example.com",
    description="Comprehensive security testing tool for Microsoft Entra ID applications",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/your-org/entra-security-tester",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
        "Environment :: Console",
    ],
    python_requires=">=3.9",
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=7.4.3",
            "pytest-cov>=4.1.0",
            "pytest-asyncio>=0.21.1",
            "black>=23.12.0",
            "flake8>=6.1.0",
            "isort>=5.13.2",
            "mypy>=1.7.1",
            "types-requests>=2.31.0.10",
            "types-PyYAML>=6.0.12",
        ],
        "docs": [
            "sphinx>=7.2.6",
            "sphinx-rtd-theme>=2.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "entra-sec-test=src.entra_sec_test:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
    keywords=[
        "security",
        "testing",
        "entra-id",
        "azure-ad",
        "authentication",
        "jwt",
        "oauth",
        "saml",
        "penetration-testing",
        "vulnerability-assessment",
    ],
    project_urls={
        "Bug Reports": "https://github.com/your-org/entra-security-tester/issues",
        "Source": "https://github.com/your-org/entra-security-tester",
        "Documentation": "https://github.com/your-org/entra-security-tester/docs",
    },
)
