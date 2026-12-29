# Task 2: Quarterly User Access Review

## Objective
Find accounts that should no longer have access, using a review cut-off date of **30 November 2026**.

## Approach
1. Checked each user's employment status and exit or contract end date.
2. Compared these with their Directory and VPN access.
3. Flagged accounts still enabled after the person left or the contract expired.

## Findings

| Finding | Accounts | Recommended action |
|---|---|---|
| Former employees with Directory and VPN still enabled | 3 | Disable both |
| Former employee with VPN still enabled (Directory already disabled) | 1 | Disable VPN |
| Expired contractor with Directory still enabled | 1 | Disable account |

## Priority
Disable the former employees with both Directory and VPN access first, since they carry the highest risk of unauthorized sign-in and data or finance exposure. Then handle the remaining VPN and contractor accounts.
