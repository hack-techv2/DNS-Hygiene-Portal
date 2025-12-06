import React, { useEffect, useState } from 'react';
import { useSearchParams, Link } from 'react-router-dom';
import { Shield, AlertTriangle, CheckCircle2, ArrowLeft, Loader2, List, ChevronDown, ChevronUp, History } from 'lucide-react';
import RemediationCard from '../components/RemediationCard';
import HistoryTimeline from '../components/HistoryTimeline';

const Report = () => {
    const [searchParams] = useSearchParams();
    const resultId = searchParams.get('resultId');
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [showAllActions, setShowAllActions] = useState(false);

    useEffect(() => {
        if (!resultId) return;

        const fetchData = async () => {
            try {
                const response = await fetch(`/api/scan/${resultId}`);
                if (!response.ok) throw new Error('Report not found');
                const json = await response.json();

                setData(json);

                if (json.status === 'completed' || json.status === 'failed') {
                    setLoading(false);
                }
            } catch (err) {
                setError(err.message);
                setLoading(false);
            }
        };

        // Initial fetch
        fetchData();

        // Poll if pending
        const interval = setInterval(() => {
            if (loading) fetchData();
        }, 2000);

        return () => clearInterval(interval);
    }, [resultId, loading]);

    if (!resultId) {
        return (
            <div className="text-center">
                <p className="text-slate-400">No Result ID provided.</p>
                <Link to="/" className="text-primary hover:text-blue-400 mt-4 inline-block">
                    ← Go Home
                </Link>
            </div>
        );
    }

    if (error) {
        return (
            <div className="text-center">
                <div className="text-danger text-xl mb-4">Error: {error}</div>
                <Link to="/" className="text-primary hover:text-blue-400">
                    ← Scan another URL
                </Link>
            </div>
        );
    }

    // Loading state
    if (loading || !data || (data && data.status !== 'completed' && data.status !== 'failed')) {
        return (
            <div className="text-center py-20">
                <Loader2 className="w-16 h-16 animate-spin text-primary mx-auto mb-6" />
                <h2 className="text-2xl font-bold mb-4">Scanning in Progress...</h2>
                {data?.stage && (
                    <div className="text-slate-400 mb-6">
                        <p className="text-lg">{data.stage}</p>
                    </div>
                )}
                <div className="max-w-md mx-auto">
                    <div className="bg-dark-card/50 rounded-lg p-4 text-left">
                        <div className="flex items-center gap-2 mb-2">
                            <div className="w-2 h-2 bg-primary rounded-full animate-pulse"></div>
                            <span className="text-sm text-slate-300">Stage 1: Discovering subdomains</span>
                        </div>
                        <div className="flex items-center gap-2 mb-2">
                            <div className="w-2 h-2 bg-slate-600 rounded-full"></div>
                            <span className="text-sm text-slate-500">Stage 2: Fingerprinting vulnerabilities</span>
                        </div>
                        <div className="flex items-center gap-2">
                            <div className="w-2 h-2 bg-slate-600 rounded-full"></div>
                            <span className="text-sm text-slate-500">Stage 3: API verification</span>
                        </div>
                    </div>
                </div>
            </div>
        );
    }

    // Parse details
    let parsedDetails = null;
    let subdomainsList = null;
    try {
        parsedDetails = data.details ? JSON.parse(data.details) : null;
        subdomainsList = data.subdomains_list ? JSON.parse(data.subdomains_list) : null;
    } catch (e) {
        console.error("Failed to parse details:", e);
    }

    const summary = parsedDetails?.summary || {};
    const vulnerabilities = parsedDetails?.vulnerabilities || [];
    const groupedCritical = (parsedDetails?.grouped_critical || []).sort((a, b) => {
        // Sort by count descending (highest impact first)
        return (b.count || 0) - (a.count || 0);
    });
    const groupedPotential = (parsedDetails?.grouped_potential || []).sort((a, b) => {
        // Sort by count descending (highest impact first)
        return (b.count || 0) - (a.count || 0);
    });
    const actionItems = summary?.action_items || [];
    const riskLevel = data.risk_level || summary.risk_level || 'SAFE';

    // Traffic Light Display
    const getTrafficLightDisplay = () => {
        if (riskLevel === 'CRITICAL') {
            return {
                icon: <AlertTriangle className="w-16 h-16" />,
                color: 'text-danger',
                bgColor: 'bg-danger/20',
                borderColor: 'border-danger',
                title: '🚨 Critical Security Risk',
                message: summary.message || 'Critical vulnerabilities detected!'
            };
        } else if (riskLevel === 'WARNING') {
            return {
                icon: <Shield className="w-16 h-16" />,
                color: 'text-warning',
                bgColor: 'bg-warning/20',
                borderColor: 'border-warning',
                title: '⚡ Security Warning',
                message: summary.message || 'Potential issues detected.'
            };
        } else {
            return {
                icon: <CheckCircle2 className="w-16 h-16" />,
                color: 'text-success',
                bgColor: 'bg-success/20',
                borderColor: 'border-success',
                title: '✅ All Clear',
                message: summary.message || 'No critical vulnerabilities found!'
            };
        }
    };

    const display = getTrafficLightDisplay();

    return (
        <div className="space-y-6">
            {/* Navigation Buttons */}
            <div className="flex items-center justify-between">
                <Link 
                    to="/" 
                    className="inline-flex items-center gap-2 text-primary hover:text-blue-400 transition-colors"
                >
                    <ArrowLeft className="w-4 h-4" />
                    Scan another URL
                </Link>
                <Link 
                    to="/history" 
                    className="inline-flex items-center gap-2 text-slate-400 hover:text-primary transition-colors"
                >
                    <History className="w-4 h-4" />
                    View History
                </Link>
            </div>

            {/* Traffic Light Header */}
            <div className={`card border-2 ${display.borderColor} ${display.bgColor} text-center`}>
                <div className={`${display.color} flex justify-center mb-4`}>
                    {display.icon}
                </div>
                <h1 className="text-3xl font-bold mb-3">{display.title}</h1>
                <p className="text-lg text-slate-300 mb-4">{display.message}</p>
                <div className="text-slate-400 text-sm">
                    <span className="font-mono">{data.url}</span>
                </div>
                
                {/* Stats Grid */}
                <div className="grid grid-cols-3 gap-4 mt-6">
                    <div className="bg-dark-bg/40 rounded-lg p-4">
                        <div className="text-3xl font-bold text-slate-200">{data.total_subdomains}</div>
                        <div className="text-xs text-slate-400 uppercase mt-1">Subdomains</div>
                    </div>
                    <div className="bg-dark-bg/40 rounded-lg p-4">
                        <div className="text-3xl font-bold text-danger">{data.critical_count}</div>
                        <div className="text-xs text-slate-400 uppercase mt-1">Critical</div>
                    </div>
                    <div className="bg-dark-bg/40 rounded-lg p-4">
                        <div className="text-3xl font-bold text-success">{data.safe_count}</div>
                        <div className="text-xs text-slate-400 uppercase mt-1">Safe</div>
                    </div>
                </div>

                {/* Actionable Summary - Show specific affected subdomains */}
                {actionItems && actionItems.length > 0 && (
                    <div className="mt-6 pt-6 border-t border-slate-700 text-left">
                        <h4 className="font-semibold text-sm text-slate-400 mb-3">Actionable Recommendations:</h4>
                        <div className="space-y-3">
                            {actionItems
                                .sort((a, b) => {
                                    // Sort CRITICAL first, then MEDIUM
                                    if (a.severity === 'CRITICAL' && b.severity !== 'CRITICAL') return -1;
                                    if (a.severity !== 'CRITICAL' && b.severity === 'CRITICAL') return 1;
                                    return 0;
                                })
                                .slice(0, showAllActions ? actionItems.length : 3)
                                .map((item, idx) => (
                                <div key={idx} className="bg-dark-bg/40 rounded-lg p-3">
                                    <div className="flex items-start gap-2">
                                        <span className={`mt-1 ${item.severity === 'CRITICAL' ? 'text-danger' : 'text-warning'}`}>
                                            {item.severity === 'CRITICAL' ? '🚨' : '⚠️'}
                                        </span>
                                        <div className="flex-1">
                                            <p className="text-slate-200 font-medium mb-1">{item.action}</p>
                                            <p className="text-sm text-slate-400 font-mono">{item.subdomains}</p>
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>
                        {actionItems.length > 3 && (
                            <button
                                onClick={() => setShowAllActions(!showAllActions)}
                                className="mt-3 text-primary hover:text-blue-400 text-sm font-semibold flex items-center gap-1"
                            >
                                {showAllActions ? (
                                    <>Show Less <ChevronUp className="w-4 h-4" /></>
                                ) : (
                                    <>Show {actionItems.length - 3} More <ChevronDown className="w-4 h-4" /></>
                                )}
                            </button>
                        )}
                    </div>
                )}

                {/* Priority Action */}
                {summary.priority_action && (
                    <div className="mt-6 pt-6 border-t border-slate-700">
                        <h4 className="font-semibold text-sm text-slate-400 mb-2">Priority Action:</h4>
                        <p className="text-slate-200">{summary.priority_action}</p>
                    </div>
                )}
            </div>

            {/* Two Column Layout */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Left Column - Vulnerabilities */}
                <div className="lg:col-span-2 space-y-6">
                    {/* Critical Verified Issues Section */}
                    {groupedCritical.length > 0 && (
                        <div>
                            <div className="flex items-center gap-3 mb-4">
                                <h2 className="text-2xl font-bold text-danger">Critical Verified Issues</h2>
                                <span className="badge badge-critical">{groupedCritical.length}</span>
                            </div>
                            <p className="text-slate-400 text-sm mb-4">
                                These vulnerabilities have been verified and can be exploited by attackers. Immediate action required.
                            </p>
                            <div className="space-y-4">
                                {groupedCritical.map((group, index) => (
                                    <RemediationCard 
                                        key={`critical-${index}`} 
                                        vulnerability={group} 
                                        isGrouped={true}
                                    />
                                ))}
                            </div>
                        </div>
                    )}
                    
                    {/* Potential Misconfigurations Section */}
                    {groupedPotential.length > 0 && (
                        <div>
                            <div className="flex items-center gap-3 mb-4">
                                <h2 className="text-2xl font-bold text-warning">Potential Misconfigurations</h2>
                                <span className="badge badge-warning">{groupedPotential.length}</span>
                            </div>
                            <p className="text-slate-400 text-sm mb-4">
                                These subdomains show signs of misconfiguration but need manual review to confirm the risk level.
                            </p>
                            <div className="space-y-4">
                                {groupedPotential.map((group, index) => (
                                    <RemediationCard 
                                        key={`potential-${index}`} 
                                        vulnerability={group} 
                                        isGrouped={true}
                                    />
                                ))}
                            </div>
                        </div>
                    )}
                    
                    {/* No Vulnerabilities Found */}
                    {groupedCritical.length === 0 && groupedPotential.length === 0 && (
                        <div className="card text-center py-12">
                            <CheckCircle2 className="w-16 h-16 text-success mx-auto mb-4" />
                            <h3 className="text-xl font-semibold mb-2">Great News!</h3>
                            <p className="text-slate-400">
                                We didn't find any subdomain takeover vulnerabilities.<br />
                                Your DNS hygiene looks good!
                            </p>
                        </div>
                    )}
                    
                    {/* Subdomains List Section */}
                    {data.include_subdomains && subdomainsList && subdomainsList.length > 0 && (
                        <div className="card mt-6">
                            <div className="flex items-center gap-2 mb-4">
                                <List className="w-5 h-5 text-primary" />
                                <h3 className="text-xl font-bold">Discovered Subdomains</h3>
                            </div>
                            <p className="text-sm text-slate-400 mb-4">
                                Found {subdomainsList.length} subdomain{subdomainsList.length !== 1 ? 's' : ''} during the scan
                            </p>
                            <div className="max-h-96 overflow-y-auto">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                    {subdomainsList.map((subdomain, index) => (
                                        <div 
                                            key={index}
                                            className="bg-dark-bg/40 rounded px-3 py-2 text-sm font-mono text-slate-300 hover:bg-dark-bg/60 transition-colors"
                                        >
                                            {subdomain}
                                        </div>
                                    ))}
                                </div>
                            </div>
                        </div>
                    )}
                </div>

                {/* Right Column - Timeline */}
                <div className="lg:col-span-1">
                    <HistoryTimeline scanData={data} />
                </div>
            </div>
        </div>
    );
};

export default Report;
