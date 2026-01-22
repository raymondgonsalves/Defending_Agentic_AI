import time
from colorama import Fore, Style

import EXECUTOR
from ISOLATION_POLICY import score_threat, should_offer_isolation, ISOLATION_SCORE_THRESHOLD


def get_isolation_skip_reason(threat: dict, query_context: dict, final_score: int) -> tuple[str, str]:
    if not query_context.get("about_individual_host", False):
        return ("SKIP_NOT_HOST_QUERY", "Query is not about an individual host.")

    iocs = threat.get("indicators_of_compromise", []) or []
    if len(iocs) == 0:
        return ("SKIP_NO_IOCS", "No indicators of compromise were provided.")

    log_lines = threat.get("log_lines", []) or []
    if len(log_lines) < 3:
        return ("SKIP_INSUFFICIENT_LOG_EVIDENCE", "Fewer than 3 supporting log entries were provided.")

    if final_score < ISOLATION_SCORE_THRESHOLD:
        return ("SKIP_SCORE_BELOW_THRESHOLD", f"Risk score {final_score} is below threshold {ISOLATION_SCORE_THRESHOLD}.")

    return ("ELIGIBLE", "Eligible for isolation.")


def process_risk_scoring_and_isolation(threats, query_context, token):
    # One-line legend (printed once)
    print(
        Fore.CYAN
        + "[i] ISOLATION DETERMINATION PHASE: The agent calculates a deterministic risk score and applies policy gates before offering isolation."
        + Style.RESET_ALL
    )

    # Summary counters
    total = 0
    advisory = 0
    eligible = 0
    isolated = 0
    user_skipped = 0
    errors = 0

    decision_times = []

    device = query_context.get("device_name", "UNKNOWN")

    for idx, threat in enumerate(threats, start=1):
        total += 1
        start_ts = time.perf_counter()

        title = threat.get("title", "(no title)")

        # -------------------------
        # Score (once per threat)
        # -------------------------
        try:
            final_score, score_explanation, raw_score = score_threat(threat)
        except Exception as e:
            errors += 1
            elapsed = time.perf_counter() - start_ts
            decision_times.append(elapsed)

            # Header for errors (treat as advisory)
            print(Fore.LIGHTYELLOW_EX + Style.BRIGHT)
            print(
                f"\n=============== Potential Threat #{idx}  /  ISOLATION DETERMINATION CALCULATION  [ADVISORY] ===============\n"
                + Style.RESET_ALL
            )
            print(f"{Fore.LIGHTCYAN_EX}Title: {title}{Fore.RESET}\n")

            print(Fore.RED + f"[!] Scoring error: {e}" + Style.RESET_ALL)
            print(Fore.RED + f"[!] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)
            continue

        # -------------------------
        # Eligibility gate (once)
        # -------------------------
        is_eligible = should_offer_isolation(
            finding=threat,
            about_individual_host=query_context.get("about_individual_host", False),
        )

        # Dynamic header formatting
        status_tag = "[ELIGIBLE]" if is_eligible else "[ADVISORY]"
        heading_color = Fore.LIGHTRED_EX if is_eligible else Fore.LIGHTYELLOW_EX

        # -------------------------
        # Header (once per threat, colored + tagged)
        # -------------------------
        print(heading_color + Style.BRIGHT)
        print(
            f"\n=============== Potential Threat #{idx}  /  ISOLATION DETERMINATION CALCULATION  {status_tag} ===============\n"
            + Style.RESET_ALL
        )
        print(f"{Fore.LIGHTCYAN_EX}Title: {title}{Fore.RESET}\n")

        # -------------------------
        # Score output (once per threat)
        # -------------------------
        print(Fore.CYAN + f"[i] Final Risk Score (capped at 100): {final_score}" + Style.RESET_ALL)
        print(Fore.CYAN + f"[i] Raw Total Risk Score (before cap): {raw_score}" + Style.RESET_ALL)

        print(Fore.CYAN + "[i] Score Breakdown:" + Style.RESET_ALL)
        for line in score_explanation.splitlines():
            print(f"  {line}")

        # Reason code (for skip output)
        reason_code, reason_msg = get_isolation_skip_reason(threat, query_context, final_score)

        # -------------------------
        # If NOT eligible: print once, continue
        # -------------------------
        if not is_eligible:
            advisory += 1
            elapsed = time.perf_counter() - start_ts
            decision_times.append(elapsed)

            print(
                Fore.LIGHTBLUE_EX
                + f"\n[i] Isolation skipped. ReasonCode={reason_code} — {reason_msg}"
                + Style.RESET_ALL
            )
            print(Fore.LIGHTBLUE_EX + f"[i] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)
            continue

        # -------------------------
        # Eligible: prompt once
        # -------------------------
        eligible += 1
        print(
            Fore.YELLOW
            + f"\n[!] Risk score {final_score} meets the threshold ({ISOLATION_SCORE_THRESHOLD}) for isolation."
            + Style.RESET_ALL
        )

        confirm = input(
            f"{Fore.RED}{Style.BRIGHT}Would you like to isolate the device {device}? (yes/no): "
            + Style.RESET_ALL
        ).strip().lower()

        if not confirm.startswith("y"):
            user_skipped += 1
            elapsed = time.perf_counter() - start_ts
            decision_times.append(elapsed)

            print(Fore.CYAN + "[i] Isolation skipped by user." + Style.RESET_ALL)
            print(Fore.CYAN + f"[i] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)
            continue

        # -------------------------
        # Execute isolation once
        # -------------------------
        try:
            machine_id = EXECUTOR.get_mde_workstation_id_from_name(
                token=token,
                device_name=device,
            )

            if not machine_id:
                errors += 1
                elapsed = time.perf_counter() - start_ts
                decision_times.append(elapsed)

                print(Fore.RED + "[!] Could not resolve machine ID; isolation not performed." + Style.RESET_ALL)
                print(Fore.RED + f"[!] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)
                continue

            ok = EXECUTOR.quarantine_virtual_machine(
                token=token,
                machine_id=machine_id,
            )

            elapsed = time.perf_counter() - start_ts
            decision_times.append(elapsed)

            if ok:
                isolated += 1
                print(Fore.GREEN + "[+] VM successfully isolated." + Style.RESET_ALL)
                print(
                    Fore.CYAN
                    + "Reminder: Release the VM from isolation when appropriate at: "
                    + Style.RESET_ALL
                    + "https://security.microsoft.com/"
                )
                print(Fore.GREEN + f"[i] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)
            else:
                errors += 1
                print(Fore.RED + "[!] Isolation API call failed or returned false." + Style.RESET_ALL)
                print(Fore.RED + f"[!] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)

        except Exception as e:
            errors += 1
            elapsed = time.perf_counter() - start_ts
            decision_times.append(elapsed)

            print(Fore.RED + f"[!] Isolation exception: {e}" + Style.RESET_ALL)
            print(Fore.RED + f"[!] Decision time: {elapsed:.2f}s" + Style.RESET_ALL)

    # -------------------------
    # Final summary (NO rescoring, NO reprinting)
    # -------------------------
    print("\n================== Isolation Decision Summary ==================\n")
    print(Fore.WHITE + f"Total threats reviewed: {total}" + Style.RESET_ALL)
    print(Fore.LIGHTBLUE_EX + f"Advisory (not eligible): {advisory}" + Style.RESET_ALL)
    print(Fore.YELLOW + f"Eligible for isolation: {eligible}" + Style.RESET_ALL)
    print(Fore.GREEN + f"Isolated (executed): {isolated}" + Style.RESET_ALL)
    print(Fore.CYAN + f"Eligible but user skipped: {user_skipped}" + Style.RESET_ALL)

    # Final completion banner
    print("\n\n" + Fore.GREEN + Style.BRIGHT
      + "======= Investigation, Analysis and Report COMPLETED ======="
      + Style.RESET_ALL + "\n\n")

    if errors:
        print(Fore.RED + f"Errors: {errors}" + Style.RESET_ALL)


