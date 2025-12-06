# Subdomain Listing Feature

## Overview
Added a new feature that allows users to optionally include a full list of discovered subdomains in their scan report.

## Changes Made

### Frontend Changes

#### 1. InputForm.jsx
- Added a checkbox option `includeSubdomains` state
- Updated the scan API call to send `include_subdomains` parameter
- Added UI checkbox with label "Include full list of discovered subdomains in report"

#### 2. Report.jsx
- Imported `List` icon from lucide-react
- Added parsing of `subdomains_list` from scan data
- Added new section to display discovered subdomains when:
  - `include_subdomains` was checked by user
  - Subdomains list is available
- Subdomains displayed in a 2-column grid with scrollable container (max-height: 96)

### Backend Changes

#### 1. models.py (ScanResult model)
- Added `include_subdomains: bool = False` - Flag to track if user requested subdomain listing
- Added `subdomains_list: Optional[str] = None` - JSON array of discovered subdomains

#### 2. main.py
- Updated `ScanRequest` model to accept `include_subdomains: bool = False`
- Modified `process_scan_async()` to accept and use `include_subdomains` parameter
- Added logic to store subdomain list as JSON when requested:
  ```python
  if include_subdomains and pipeline_results.get("subdomains_found"):
      scan.subdomains_list = json.dumps(pipeline_results.get("subdomains_found", []))
  ```
- Updated `process_scan()` wrapper to pass `include_subdomains` parameter
- Modified `initiate_scan()` to store `include_subdomains` flag and pass it to background task

#### 3. orchestrator.py
- No changes needed - already returns `subdomains_found` array in pipeline results

## Database Schema Changes

Two new columns added to `ScanResult` table:
- `include_subdomains` (BOOLEAN, default: FALSE)
- `subdomains_list` (TEXT, nullable) - Stores JSON array of subdomain strings

## How to Use

1. On the home page, enter a domain to scan
2. Check the box "Include full list of discovered subdomains in report"
3. Click "Scan Now"
4. After the scan completes, the report will show a "Discovered Subdomains" section with all found subdomains
5. If the checkbox is not checked, the report will only show total count but not the full list

## Testing

To test the feature:

1. Ensure backend is running:
   ```bash
   cd backend
   python -m venv venv
   venv\Scripts\activate  # Windows
   pip install -r requirements.txt
   uvicorn main:app --reload
   ```

2. Ensure frontend is running:
   ```bash
   cd frontend
   npm run dev
   ```

3. Navigate to http://localhost:5173
4. Test with checkbox checked and unchecked to see the difference

## Database Migration

Since SQLModel uses SQLAlchemy's `create_all()`, new columns will be automatically added to existing tables when the backend starts. The columns are nullable/have defaults, so existing records will work fine.

If you need a clean database:
```bash
# Stop the backend first
rm database.db
# Restart backend - it will create a fresh database
```

## UI/UX Notes

- Subdomains are displayed in a clean, monospaced font
- The list is scrollable for domains with many subdomains
- Each subdomain has a subtle hover effect
- The section only appears when both:
  1. User opted in via checkbox
  2. Subdomains were actually found during scan

