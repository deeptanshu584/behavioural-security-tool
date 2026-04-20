from datetime import datetime
import json
from pathlib import Path
import shutil
import subprocess
import time
import typer

from modules import (
    anomaly_detection,
    dynamic_analysis,
    explainability,
    sequence_model,
    static_analysis,
    threat_intel,
)


app = typer.Typer(help="Hybrid Behavioural Security Analysis Tool for Android APKs")

VERSION = "0.2.0"


@app.command()
def analyze(apk_path: str, save_results: bool = True):
    """Analyze an APK for suspicious behavioral patterns."""

    typer.secho(
        f"\nStarting Analysis for: {apk_path}", fg=typer.colors.BRIGHT_BLUE, bold=True
    )

    # Initialize results dictionary
    analysis_results = {
        "apk_path": apk_path,
        "apk_name": Path(apk_path).stem,
        "timestamp": datetime.now().isoformat(),
        "version": VERSION,
    }

    try:
        typer.echo("\n[1] Static Analysis")
        static_data = static_analysis.run(apk_path)
        analysis_results["static_analysis"] = static_data
        time.sleep(0.5)

        typer.echo("\n[2] Dynamic Analysis")
        log_data = dynamic_analysis.run(apk_path)
        analysis_results["dynamic_analysis"] = {
            "traces": log_data,
            "trace_count": len(log_data),
        }
        time.sleep(0.5)

        typer.echo("\n[3] Sequence Extraction")
        sequences = sequence_model.extract(log_data)
        analysis_results["sequences"] = {
            "sequences": [
                list(seq) for seq in sequences
            ],  # Convert tuples to lists for JSON
            "sequence_count": len(sequences),
        }
        time.sleep(0.5)

        typer.echo("\n[4] Anomaly Detection")
        verdict = anomaly_detection.detect(sequences)
        analysis_results["detection"] = verdict
        time.sleep(0.5)

        typer.echo("\n[5] Threat Intelligence (The Global Brain)")
        ips = static_data.get("network_indicators", {}).get("ips", [])
        intel_report = threat_intel.run_intel_report(apk_path, ips=ips)
        analysis_results["threat_intel"] = intel_report
        time.sleep(0.5)

        typer.echo("\n[6] Explainability & Reporting")
        report = explainability.generate(verdict, static_data)
        analysis_results["report_text"] = report

        # Generate JSON report as well
        json_report = explainability.generate_json_report(verdict, static_data)
        analysis_results["structured_report"] = json_report
        time.sleep(0.5)

        typer.secho("\nAnalysis Complete!", fg=typer.colors.GREEN, bold=True)
        typer.echo(report)

        # Save results if requested
        if save_results:
            _save_analysis_results(analysis_results)

    except Exception as e:
        typer.secho(f"\n✗ Analysis failed: {str(e)}", fg=typer.colors.RED)
        analysis_results["status"] = "failed"
        analysis_results["error"] = str(e)
        if save_results:
            _save_analysis_results(analysis_results)
        raise typer.Exit(code=1)


@app.command()
def train(dataset_path: str = "data/benign_apks"):
    """Train anomaly detection model on benign APK dataset."""

    typer.secho("\nTraining Anomaly Detection Model", fg=typer.colors.CYAN, bold=True)
    typer.echo(f"Dataset path: {dataset_path}\n")

    # Check if dataset path exists
    dataset_dir = Path(dataset_path)
    if not dataset_dir.exists():
        typer.secho(
            f"✗ Dataset directory not found: {dataset_path}", fg=typer.colors.RED
        )
        typer.echo("\nCreate the directory and add benign APK files:")
        typer.echo(f"  mkdir -p {dataset_path}")
        typer.echo(f"  # Add APK files to {dataset_path}")
        raise typer.Exit(code=1)

    # Find APK files
    apk_files = list(dataset_dir.glob("*.apk"))

    if not apk_files:
        typer.secho(f"✗ No APK files found in {dataset_path}", fg=typer.colors.YELLOW)
        typer.echo("\nAdd benign APK files to train the model.")
        raise typer.Exit(code=1)

    typer.echo(f"Found {len(apk_files)} APK files for training\n")

    # Collect sequences from all benign APKs
    all_sequences = []

    with typer.progressbar(apk_files, label="Processing APKs") as progress:
        for apk_file in progress:
            try:
                # Run dynamic analysis
                logs = dynamic_analysis.run(str(apk_file))

                # Extract sequences
                sequences = sequence_model.extract(logs)

                if sequences:
                    all_sequences.append(sequences)

            except Exception as e:
                typer.echo(f"\n⚠ Skipping {apk_file.name}: {str(e)}")
                continue

    if not all_sequences:
        typer.secho(
            "\n✗ No valid sequences extracted from dataset", fg=typer.colors.RED
        )
        raise typer.Exit(code=1)

    typer.echo(f"\n✓ Collected sequences from {len(all_sequences)} APKs")

    # Train model
    typer.echo("Training Isolation Forest model...")
    anomaly_detection.train_model(all_sequences)

    typer.secho("\n✅ Model training complete!", fg=typer.colors.GREEN, bold=True)
    typer.echo("Model saved to: models/anomaly_detector.pkl")
    typer.echo("\nYou can now use 'analyze' command with trained model.")


@app.command()
def report(detailed: bool = False, latest: bool = True):
    """Show analysis report."""

    if latest:
        # Find latest analysis result
        results_dir = Path("results/analysis")

        if not results_dir.exists():
            typer.secho("✗ No analysis results found", fg=typer.colors.YELLOW)
            typer.echo("\nRun 'python main.py analyze <apk_path>' first.")
            raise typer.Exit(code=1)

        result_files = sorted(
            results_dir.glob("*_analysis.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

        if not result_files:
            typer.secho("✗ No analysis results found", fg=typer.colors.YELLOW)
            raise typer.Exit(code=1)

        latest_file = result_files[0]
        typer.secho("\n📄 Latest Analysis Report", fg=typer.colors.CYAN, bold=True)
        typer.echo(f"File: {latest_file.name}\n")

        with open(latest_file, "r") as f:
            data = json.load(f)

        # Display report text
        if "report_text" in data:
            typer.echo(data["report_text"])

        # Display detailed JSON if requested
        if detailed:
            typer.echo("\n" + "=" * 70)
            typer.echo("DETAILED JSON REPORT")
            typer.echo("=" * 70 + "\n")
            typer.echo(json.dumps(data, indent=2))

    else:
        # Show demo report
        typer.echo("Displaying demo report:\n")
        demo_report_path = Path("results/reports/demo_report.txt")
        if demo_report_path.exists():
            with open(demo_report_path, "r") as f:
                typer.echo(f.read())
        else:
            typer.secho("✗ Demo report not found", fg=typer.colors.YELLOW)


@app.command()
def list_results():
    """List all analysis results."""

    results_dir = Path("results/analysis")

    if not results_dir.exists():
        typer.secho("✗ No analysis results found", fg=typer.colors.YELLOW)
        raise typer.Exit(code=1)

    result_files = sorted(
        results_dir.glob("*_analysis.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )

    if not result_files:
        typer.secho("✗ No analysis results found", fg=typer.colors.YELLOW)
        raise typer.Exit(code=1)

    typer.secho(
        f"\n📊 Analysis Results ({len(result_files)} files)\n",
        fg=typer.colors.CYAN,
        bold=True,
    )

    for i, file_path in enumerate(result_files, 1):
        with open(file_path, "r") as f:
            data = json.load(f)

        timestamp = data.get("timestamp", "Unknown")
        apk_name = data.get("apk_name", "Unknown")
        verdict = data.get("detection", {}).get("verdict", "Unknown")
        score = data.get("detection", {}).get("score", 0)

        # Color code based on verdict
        color = typer.colors.RED if verdict == "Suspicious" else typer.colors.GREEN

        typer.echo(f"{i}. {apk_name}")
        typer.echo(f"   Time: {timestamp}")
        typer.secho(f"   Verdict: {verdict} (Score: {score})", fg=color)
        typer.echo(f"   File: {file_path.name}\n")


@app.command()
def doctor():
    """Check if the environment and connected device are ready for analysis."""
    typer.secho("\n🩺 Running System & Device Diagnostics...", fg=typer.colors.CYAN, bold=True)
    
    # 1. Local Tool Check
    typer.echo("\n[Local Tools]")
    tools = ["apktool", "jadx", "adb", "tshark"]
    for tool in tools:
        path = shutil.which(tool)
        status = "✓" if path else "✗"
        color = typer.colors.GREEN if path else typer.colors.RED
        typer.echo(f"  {typer.style(status, fg=color)} {tool.ljust(10)} : {path or 'Not Found'}")

    # 2. Device Check
    typer.echo("\n[Connected Device]")
    try:
        result = subprocess.run(["adb", "devices"], capture_output=True, text=True)
        devices = [line for line in result.stdout.strip().split("\n")[1:] if "device" in line]
        
        if not devices:
            typer.secho("  ✗ No device detected via ADB. Connect your phone!", fg=typer.colors.RED)
            return

        typer.secho(f"  ✓ Device detected: {devices[0]}", fg=typer.colors.GREEN)

        # Check for Root
        root_check = subprocess.run(["adb", "shell", "su -c 'id'"], capture_output=True, text=True)
        if "uid=0" in root_check.stdout:
            typer.secho("  ✓ Root Access     : Granted", fg=typer.colors.GREEN)
        else:
            typer.secho("  ✗ Root Access     : Denied or Not Available", fg=typer.colors.YELLOW)

        # Check for Frida Server
        frida_check = subprocess.run(["adb", "shell", "ps | grep frida-server"], capture_output=True, text=True)
        if "frida-server" in frida_check.stdout:
            typer.secho("  ✓ Frida Server    : Running", fg=typer.colors.GREEN)
        else:
            typer.secho("  ✗ Frida Server    : Not Running (Run 'su -c /data/local/tmp/frida-server &')", fg=typer.colors.YELLOW)

        # Check for tcpdump
        tcpdump_check = subprocess.run(["adb", "shell", "which tcpdump || ls /data/local/tmp/tcpdump"], capture_output=True, text=True)
        if tcpdump_check.stdout.strip():
            typer.secho("  ✓ tcpdump         : Found", fg=typer.colors.GREEN)
        else:
            typer.secho("  ✗ tcpdump         : Not Found on device", fg=typer.colors.RED)

    except Exception as e:
        typer.echo(f"  ✗ Error checking device: {e}")

    typer.echo("\n" + "="*40)
    typer.echo("Diagnostics Complete.")


@app.command()
def version():
    """Display current tool version."""
    typer.secho(
        f"Behavioural Security Tool v{VERSION}", fg=typer.colors.CYAN, bold=True
    )
    typer.echo("Authors: Ahmed Sahigara, Deeptanshu Shekhawat, Shrihari NG")
    typer.echo("Institute: Manipal Institute of Technology")


def _save_analysis_results(results: dict):
    """Save analysis results to JSON file"""

    # Create results directory
    results_dir = Path("results/analysis")
    results_dir.mkdir(parents=True, exist_ok=True)

    # Generate filename
    apk_name = results.get("apk_name", "unknown")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{apk_name}_{timestamp}_analysis.json"

    output_path = results_dir / filename

    # Save results
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)

    typer.echo(f"\n💾 Results saved: {output_path}")


if __name__ == "__main__":
    app()
