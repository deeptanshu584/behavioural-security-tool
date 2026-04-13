from setuptools import setup, find_packages

setup(
    name="behavioural-security-tool",
    version="1.0.0",
    description="Behavioral Security Analysis Tool for Android APKs",
    author="Ahmed Sahigara, Deeptanshu Shekhawat, Shrihari NG",
    packages=find_packages(),
    install_requires=[
        "androguard>=4.0.0",
        "scikit-learn>=1.3.0",
        "numpy>=1.24.0",
    ],
    extras_require={
        "frida": ["frida>=16.0.0", "frida-tools>=12.0.0"],
        "dev": ["pytest>=7.0.0", "black>=23.0.0", "flake8>=6.0.0"],
    },
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "android-security-tool=main:main",
        ],
    },
)
