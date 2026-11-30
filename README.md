# Project-Browser_history

# Browser History Forensics with SQLite

Triage workflow for extracting and timelining Chromium (Chrome/Edge) browser history from an endpoint during an investigation.

![Status](https://img.shields.io/badge/status-complete-brightgreen)
![Focus](https://img.shields.io/badge/focus-DFIR-blue)
![Tooling](https://img.shields.io/badge/tool-DB%20Browser%20for%20SQLite-lightgrey)

## Table of Contents

- [Overview](#overview)
- [Scenario](#scenario)
- [Tools](#tools)
- [Methodology](#methodology)
- [The Query](#the-query)
- [Field Reference](#field-reference)
- [Timestamp Conversion](#timestamp-conversion)
- [Findings](#findings)
- [Limitations](#limitations)
- [Lessons Learned](#lessons-learned)
- [Skills Demonstrated](#skills-demonstrated)

## Overview

Chromium-based browsers store browsing activity in a local SQLite database. This project documents a repeatable process for collecting that database from a user's machine, querying it, and converting its timestamps into a readable timeline for incident response.

## Scenario

During a security investigation, I needed to determine which sites a user visited, when, how they got there, and how long they stayed. After a remote session on the user's workstation, I collected the browser history and analyzed it offline.

> **Authorization:** This was performed as part of an authorized investigation. Only collect browser data from systems you are permitted to examine.

## Tools

| Tool | Purpose |
|------|---------|
| Remote support session | Access the user's endpoint |
| Windows File Explorer | Navigate to the hidden profile folder |
| DB Browser for SQLite | Open the database and run queries |
| SQL | Join, filter, and convert history data |
| CSV export | Share results and build the timeline |

## Methodology

1. **Connect** to the user's machine through the remote session tool.
2. **Locate the browser profile folder.** It sits under the hidden `AppData` directory, so enable hidden items or type the path directly:
   - Chrome: `C:\Users\<username>\AppData\Local\Google\Chrome\User Data\Default\`
   - Edge: `C:\Users\<username>\AppData\Local\Microsoft\Edge\User Data\Default\`
   - Additional profiles appear as `Profile 1`, `Profile 2`, etc. Check each one.
3. **Identify the `History` file.** It has no extension and is a SQLite database.
4. **Copy it to a working location.** The original is locked while the browser is running, so copy it or have the user close the browser first. Analyzing a copy also preserves the original.
5. **Open the copy in DB Browser for SQLite** (set the file picker to "All files").
6. **Run the query** in the Execute SQL tab.
7. **Export the results to CSV** for the timeline and case notes.

## The Query

```sql
SELECT
    urls.id AS url_id,
    urls.url,
    urls.title,
    urls.visit_count,
    urls.typed_count,
    visits.id AS visit_id,
    visits.visit_time AS visit_time_raw,
    datetime(visits.visit_time / 1000000 - 11644473600, 'unixepoch') AS visit_time_utc,
    datetime(visits.visit_time / 1000000 - 11644473600, 'unixepoch', 'localtime') AS visit_time_local,
    visits.from_visit,
    visits.transition,
    visits.visit_duration,
    (visits.visit_duration / 1000000.0) AS visit_duration_seconds
FROM urls
JOIN visits ON urls.id = visits.url
ORDER BY visits.visit_time DESC;
```

### How it works

- Joins `urls` (unique URLs, titles, total counts) with `visits` (every individual visit event).
- Converts Chromium timestamps to UTC and local time.
- Converts visit duration from microseconds to seconds.
- Sorts newest first so recent activity is at the top.

## Field Reference

| Field | Meaning |
|-------|---------|
| `url` / `title` | The page address and its title |
| `visit_count` | Total visits to that URL |
| `typed_count` | Times the URL was typed directly into the address bar |
| `visit_time_raw` | Original Chromium timestamp |
| `visit_time_utc` | Converted UTC time (use this for timelines) |
| `from_visit` | ID of the visit that led here, used to trace click chains |
| `transition` | How the page was reached (link, typed, bookmark, redirect, etc.) |
| `visit_duration_seconds` | Approximate time spent on the page |

### Optional: decode the transition type

The lowest byte of `transition` holds the core type (the rest are qualifier flags). To read just the core type:

```sql
visits.transition & 255 AS transition_core
```

| Value | Core type |
|-------|-----------|
| 0 | Link click |
| 1 | Typed URL |
| 2 | Auto bookmark |
| 3 | Auto subframe |
| 4 | Manual subframe |
| 5 | Generated (e.g., search from address bar) |
| 6 | Start page |
| 7 | Form submit |
| 8 | Reload |
| 9 | Keyword |
| 10 | Keyword generated |

## Timestamp Conversion

Chromium stores times as **microseconds since January 1, 1601 (WebKit epoch)**.

```
unix_seconds = (visit_time / 1,000,000) - 11,644,473,600
```

- Dividing by 1,000,000 converts microseconds to seconds.
- `11644473600` is the number of seconds between 1601-01-01 and 1970-01-01.
- `datetime(..., 'unixepoch')` then turns it into a readable UTC value.

> **Note:** The `'localtime'` modifier uses the timezone of the machine running the query, not the user's machine. For incident timelines, rely on the UTC column.

## Findings

> Replace with sanitized results from your own case. Do not publish real URLs, usernames, or internal details.

- [Example: Identified the first visit to the suspicious domain at `YYYY-MM-DD HH:MM:SS UTC`]
- [Example: Used `from_visit` to trace the redirect chain back to a phishing link]
- [Example: Confirmed the user navigated by link click, not typed URL]
- [Example: Correlated browser timestamps with email and endpoint alert times]

## Limitations

- Incognito/InPrivate sessions are not recorded.
- Cleared history removes evidence, though deleted SQLite rows can sometimes be recovered.
- Synced profiles may
