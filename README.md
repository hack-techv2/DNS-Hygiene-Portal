# DNS Hygiene Portal

Enhancing DNS hygiene by identifying vulnerable subdomains through automated subdomain takeover detection.

## 🚀 Quick Start with Docker (Recommended)

### Prerequisites
- Docker Desktop installed ([Download here](https://www.docker.com/products/docker-desktop))
- Docker Compose (included with Docker Desktop)

### One-Liner Setup

**Windows (PowerShell):**
```powershell
docker-compose up --build
```

**Linux/macOS:**
```bash
docker-compose up --build
```

The application will be available at:
- **Frontend:** http://localhost:3000
- **Backend API:** http://localhost:8000

### Docker Commands

```bash
# Start the application (builds if needed)
docker-compose up --build

# Start in detached mode (background)
docker-compose up -d --build

# Stop the application
docker-compose down

# Stop and remove volumes (clears database)
docker-compose down -v

# View logs
docker-compose logs -f

# View logs for specific service
docker-compose logs -f backend
docker-compose logs -f frontend

# Rebuild containers after code changes
docker-compose up --build --force-recreate
```

## 🎯 Features

- **3-Stage Pipeline:**
  - Stage 1: Subdomain Discovery
  - Stage 2: DNS Fingerprinting with Recursive Resolution
  - Stage 3: Vulnerability Verification

- **Comprehensive Detection:**
  - Identifies subdomain takeover vulnerabilities
  - Verifies CNAME records and DNS configurations
  - Detects dangling DNS entries across multiple cloud providers
  - **Recursive DNS resolution** for A and AAAA records
  - **IP reachability checks** to detect dangling IPs
  - Identifies A/AAAA records pointing to deallocated cloud resources

- **Advanced DNS Analysis:**
  - Resolves complete CNAME chains (up to 10 levels deep)
  - Checks A and AAAA records on final CNAME targets
  - Detects unreachable IPs indicating deallocated cloud resources
  - Distinguishes between NXDOMAIN and dangling IP vulnerabilities
  - **Smart filtering**: Excludes direct A records (no CNAME) from vulnerability scans, as subdomain takeovers primarily occur via CNAME misconfigurations

- **Detailed Reporting:**
  - Executive summaries with risk levels
  - Remediation steps for each vulnerability
  - Historical scan tracking
  - Subdomain enumeration (optional)
  - A/AAAA record information in vulnerability reports

## 🏗️ Architecture

### Backend
- **Framework:** FastAPI
- **Database:** SQLite with SQLModel ORM
- **DNS Resolution:** dnspython, aiodns
- **HTTP Client:** aiohttp for async verification

### Frontend
- **Framework:** React 19
- **Routing:** React Router v7
- **Styling:** TailwindCSS 4
- **Icons:** Lucide React
- **Build Tool:** Vite

### Docker Architecture
- **Backend Container:** Python 3.10 slim image running FastAPI with Uvicorn
- **Frontend Container:** Multi-stage build with Node.js (builder) and Nginx (production)
- **Networking:** Isolated bridge network for inter-container communication
- **Persistence:** Named volume for database storage

## 🔧 Configuration

### Port Mapping

Default ports can be changed in `docker-compose.yml`:

```yaml
services:
  backend:
    ports:
      - "8000:8000"  # Change first number for host port
  
  frontend:
    ports:
      - "3000:80"    # Change first number for host port
```

## 📊 API Endpoints

- `POST /api/scan` - Initiate a new scan
- `GET /api/scan/{scan_id}` - Get scan status
- `GET /api/scan/{scan_id}/vulnerabilities` - Get vulnerabilities for a scan
- `GET /` - API health check

## 🐳 Docker Troubleshooting

### Containers won't start
```bash
# Check container logs
docker-compose logs

# Check if ports are already in use
docker ps -a

# Remove all stopped containers and rebuild
docker-compose down -v
docker-compose up --build
```

### Database issues
```bash
# Reset database by removing the volume
docker-compose down -v
docker-compose up --build
```

### Code changes not reflected
```bash
# Force rebuild without cache
docker-compose build --no-cache
docker-compose up
```

### Permission issues (Linux)
```bash
# Fix volume permissions
sudo chown -R $USER:$USER .
```

## 📁 Project Structure
