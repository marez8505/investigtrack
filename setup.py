"""
setup.py — Package installer
==============================
TEACHABLE MOMENT — pip installable packages:
  Running `pip install -e .` (editable install) lets Python find the
  'investigtrack' command from anywhere in your terminal.

  The -e flag means "editable" — changes to source files take effect
  immediately without reinstalling. Perfect for development.

  pyproject.toml is the modern replacement for setup.py, but setup.py
  is still widely used and worth understanding.
"""

from setuptools import setup, find_packages

setup(
    name="investigtrack",
    version="1.0.0",
    description="OSINT web evidence tracker inspired by Hunchly",
    author="InvestiTrack Contributors",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.0",
        "flask>=3.0.0",
        "jinja2>=3.1.6",
    ],
    entry_points={
        "console_scripts": [
            # This creates the 'investigtrack' command in your terminal
            "investigtrack=investigtrack.cli:run_cli",
        ],
    },
    include_package_data=True,
    package_data={
        "": ["templates/**/*.html", "static/**/*"],
    },
)
