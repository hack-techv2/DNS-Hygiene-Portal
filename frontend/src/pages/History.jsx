import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { 
    Shield, 
    AlertTriangle, 
    CheckCircle2, 
    Clock, 
    ArrowLeft, 
    Loader2,
    ExternalLink,
    Search,
    Filter
} from 'lucide-react';

const History = () => {
    const [scans, setScans] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [searchTerm, setSearchTerm] = useState('');
    const [filterStatus, setFilterStatus] = useState('all');

    useEffect(() => {
        const fetchScans = async () => {
            try {
                const response = await fetch('/api/scans?limit=100');
                if (!response.ok) throw new Error('Failed to fetch scans');
                const data = await response.json();
                setScans(data.scans || []);
            } catch (err) {
                setError(err.message);
            } finally {
                setLoading(false);
            }
        };

        fetchScans();
    }, []);

    const getStatusIcon = (status) => {
        switch (status) {
            case 'completed':
                return <CheckCircle2 className="w-5 h-5 text-success" />;
            case 'failed':
                return <AlertTriangle className="w-5 h-5 text-danger" />;
            case 'pending':
            case 'discovery':
            case 'verification':
                return <Loader2 className="w-5 h-5 text-primary animate-spin" />;
            default:
                return <Clock className="w-5 h-5 text-slate-400" />;
        }
    };

    const getRiskBadge = (riskLevel) => {
        if (!riskLevel) return null;
        
        const badges = {
            'CRITICAL': 'badge-critical',
            'WARNING': 'badge-warning',
            'SAFE': 'badge-success'
        };
        
        return (
            <span className={`badge ${badges[riskLevel] || 'badge-warning'}`}>
                {riskLevel}
            </span>
        );
    };

    const formatDate = (dateString) => {
        if (!dateString) return 'N/A';
        const date = new Date(dateString);
        return date.toLocaleString('en-US', {
            month: 'short',
            day: 'numeric',
            year: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        });
    };

    // Filter scans
    const filteredScans = scans.filter(scan => {
        const matchesSearch = scan.url.toLowerCase().includes(searchTerm.toLowerCase());
        const matchesFilter = filterStatus === 'all' || scan.status === filterStatus;
        return matchesSearch && matchesFilter;
    });

    if (loading) {
        return (
            <div className="text-center py-20">
                <Loader2 className="w-16 h-16 animate-spin text-primary mx-auto mb-6" />
                <h2 className="text-2xl font-bold mb-4">Loading Scan History...</h2>
            </div>
        );
    }

    if (error) {
        return (
            <div className="text-center py-20">
                <AlertTriangle className="w-16 h-16 text-danger mx-auto mb-6" />
                <h2 className="text-2xl font-bold mb-4 text-danger">Error</h2>
                <p className="text-slate-400 mb-6">{error}</p>
                <Link to="/" className="text-primary hover:text-blue-400">
                    ← Go Home
                </Link>
            </div>
        );
    }

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <Link 
                        to="/" 
                        className="inline-flex items-center gap-2 text-primary hover:text-blue-400 transition-colors mb-4"
                    >
                        <ArrowLeft className="w-4 h-4" />
                        Back to Home
                    </Link>
                    <h1 className="text-4xl font-bold mb-2">Scan History</h1>
                    <p className="text-slate-400">
                        View and revisit all your previous DNS hygiene scans
                    </p>
                </div>
                <div className="flex items-center gap-2">
                    <Shield className="w-8 h-8 text-primary" />
                </div>
            </div>

            {/* Search and Filter */}
            <div className="card">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {/* Search */}
                    <div className="relative">
                        <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-5 h-5 text-slate-400" />
                        <input
                            type="text"
                            placeholder="Search by domain..."
                            value={searchTerm}
                            onChange={(e) => setSearchTerm(e.target.value)}
                            className="w-full pl-10 pr-4 py-2 bg-dark-bg border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:ring-2 focus:ring-primary"
                        />
                    </div>
                    
                    {/* Filter */}
                    <div className="relative">
                        <Filter className="absolute left-3 top-1/2 transform -translate-y-1/2 w-5 h-5 text-slate-400" />
                        <select
                            value={filterStatus}
                            onChange={(e) => setFilterStatus(e.target.value)}
                            className="w-full pl-10 pr-4 py-2 bg-dark-bg border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:ring-2 focus:ring-primary appearance-none"
                        >
                            <option value="all">All Status</option>
                            <option value="completed">Completed</option>
                            <option value="failed">Failed</option>
                            <option value="pending">Pending</option>
                            <option value="discovery">In Progress</option>
                        </select>
                    </div>
                </div>
            </div>

            {/* Stats Summary */}
            {scans.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                    <div className="card text-center">
                        <div className="text-3xl font-bold text-slate-200">{scans.length}</div>
                        <div className="text-sm text-slate-400 mt-1">Total Scans</div>
                    </div>
                    <div className="card text-center">
                        <div className="text-3xl font-bold text-success">
                            {scans.filter(s => s.status === 'completed').length}
                        </div>
                        <div className="text-sm text-slate-400 mt-1">Completed</div>
                    </div>
                    <div className="card text-center">
                        <div className="text-3xl font-bold text-danger">
                            {scans.filter(s => s.risk_level === 'CRITICAL').length}
                        </div>
                        <div className="text-sm text-slate-400 mt-1">Critical</div>
                    </div>
                    <div className="card text-center">
                        <div className="text-3xl font-bold text-warning">
                            {scans.filter(s => s.status === 'failed').length}
                        </div>
                        <div className="text-sm text-slate-400 mt-1">Failed</div>
                    </div>
                </div>
            )}

            {/* Scans List */}
            {filteredScans.length === 0 ? (
                <div className="card text-center py-12">
                    <Shield className="w-16 h-16 text-slate-600 mx-auto mb-4" />
                    <h3 className="text-xl font-semibold mb-2">No Scans Found</h3>
                    <p className="text-slate-400 mb-6">
                        {scans.length === 0 
                            ? "You haven't run any scans yet. Start by scanning a domain!"
                            : "No scans match your search criteria."}
                    </p>
                    {scans.length === 0 && (
                        <Link 
                            to="/" 
                            className="inline-block px-6 py-3 bg-primary text-white rounded-lg hover:bg-blue-600 transition-colors"
                        >
                            Start Your First Scan
                        </Link>
                    )}
                </div>
            ) : (
                <div className="space-y-4">
                    {filteredScans.map((scan) => (
                        <Link
                            key={scan.id}
                            to={`/report?resultId=${scan.id}`}
                            className="card hover:border-primary/50 transition-all hover:shadow-lg block"
                        >
                            <div className="flex items-start justify-between">
                                <div className="flex-1">
                                    <div className="flex items-center gap-3 mb-2">
                                        {getStatusIcon(scan.status)}
                                        <h3 className="text-xl font-bold text-slate-200 font-mono">
                                            {scan.url}
                                        </h3>
                                        {getRiskBadge(scan.risk_level)}
                                    </div>
                                    
                                    <div className="flex flex-wrap items-center gap-4 text-sm text-slate-400 mt-3">
                                        <div className="flex items-center gap-2">
                                            <Clock className="w-4 h-4" />
                                            <span>{formatDate(scan.created_at)}</span>
                                        </div>
                                        
                                        {scan.status === 'completed' && (
                                            <>
                                                <div className="flex items-center gap-2">
                                                    <Shield className="w-4 h-4" />
                                                    <span>{scan.total_subdomains} subdomains</span>
                                                </div>
                                                
                                                {scan.critical_count > 0 && (
                                                    <div className="flex items-center gap-2 text-danger">
                                                        <AlertTriangle className="w-4 h-4" />
                                                        <span>{scan.critical_count} critical</span>
                                                    </div>
                                                )}
                                                
                                                {scan.safe_count > 0 && (
                                                    <div className="flex items-center gap-2 text-success">
                                                        <CheckCircle2 className="w-4 h-4" />
                                                        <span>{scan.safe_count} safe</span>
                                                    </div>
                                                )}
                                            </>
                                        )}
                                        
                                        {scan.status !== 'completed' && scan.stage && (
                                            <div className="flex items-center gap-2 text-primary">
                                                <Loader2 className="w-4 h-4 animate-spin" />
                                                <span>{scan.stage}</span>
                                            </div>
                                        )}
                                        
                                        {scan.status === 'failed' && scan.stage && (
                                            <div className="flex items-center gap-2 text-danger">
                                                <AlertTriangle className="w-4 h-4" />
                                                <span>{scan.stage}</span>
                                            </div>
                                        )}
                                    </div>
                                </div>
                                
                                <div className="ml-4">
                                    <ExternalLink className="w-5 h-5 text-slate-400" />
                                </div>
                            </div>
                        </Link>
                    ))}
                </div>
            )}
        </div>
    );
};

export default History;

