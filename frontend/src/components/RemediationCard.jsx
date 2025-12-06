import React, { useState } from 'react';
import { AlertTriangle, CheckCircle, XCircle, ChevronDown, ChevronUp, Clock, Wrench } from 'lucide-react';

const RemediationCard = ({ vulnerability, isGrouped = false }) => {
    const [isExpanded, setIsExpanded] = useState(false);
    const [showAllSubdomains, setShowAllSubdomains] = useState(false);
    
    if (!vulnerability || !vulnerability.remediation) {
        return null;
    }

    const remediation = vulnerability.remediation;
    const isCritical = remediation.severity === 'CRITICAL';
    
    // Handle both grouped and individual vulnerabilities
    const isClaimable = isGrouped 
        ? remediation.technical_details?.claimable 
        : vulnerability.claimable;
    
    const subdomains = isGrouped && remediation.technical_details?.subdomains
        ? remediation.technical_details.subdomains
        : [vulnerability.subdomain];
    
    const cnames = isGrouped && remediation.technical_details?.cname_examples
        ? remediation.technical_details.cname_examples
        : [vulnerability.cname];

    // Severity icon and color
    const getSeverityDisplay = () => {
        if (isCritical) {
            return {
                icon: <XCircle className="w-6 h-6" />,
                color: 'text-danger',
                bgColor: 'bg-danger/10',
                borderColor: 'border-danger/30'
            };
        }
        return {
            icon: <AlertTriangle className="w-6 h-6" />,
            color: 'text-warning',
            bgColor: 'bg-warning/10',
            borderColor: 'border-warning/30'
        };
    };

    const display = getSeverityDisplay();
    
    // For displaying subdomain list
    const displayedSubdomains = showAllSubdomains ? subdomains : subdomains.slice(0, 5);
    const hasMoreSubdomains = subdomains.length > 5;

    return (
        <div className={`card border-2 ${display.borderColor} ${display.bgColor} mb-4 hover:scale-[1.01] transition-transform`}>
            {/* Header */}
            <div className="flex items-start justify-between mb-4">
                <div className="flex items-start gap-3 flex-1">
                    <div className={display.color}>
                        {display.icon}
                    </div>
                    <div className="flex-1">
                        <div className="flex items-center gap-2 mb-2">
                            <h3 className="text-xl font-bold">{remediation.title}</h3>
                            <span className={`badge ${isCritical ? 'badge-critical' : 'badge-warning'}`}>
                                {remediation.severity}
                            </span>
                            {isGrouped && subdomains.length > 1 && (
                                <span className="badge bg-slate-700 text-slate-300">
                                    {subdomains.length} subdomains
                                </span>
                            )}
                        </div>
                        <p className="text-slate-300 text-sm mb-3">
                            {remediation.description}
                        </p>
                        <div className="flex items-center gap-4 text-sm text-slate-400">
                            <div className="flex items-center gap-1">
                                <Clock className="w-4 h-4" />
                                <span>{remediation.estimated_time}</span>
                            </div>
                            <div className="flex items-center gap-1">
                                <Wrench className="w-4 h-4" />
                                <span>{remediation.difficulty}</span>
                            </div>
                        </div>
                    </div>
                </div>
                <button
                    onClick={() => setIsExpanded(!isExpanded)}
                    className="ml-4 p-2 hover:bg-slate-700/50 rounded-lg transition-colors"
                >
                    {isExpanded ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
                </button>
            </div>

            {/* Technical Details */}
            <div className="bg-dark-bg/40 rounded-lg p-3 mb-4 text-sm font-mono">
                <div className="grid grid-cols-1 gap-3">
                    {/* Subdomain(s) */}
                    <div>
                        <span className="text-slate-500">
                            {subdomains.length > 1 ? 'Affected Subdomains:' : 'Subdomain:'}
                        </span>
                        {subdomains.length === 1 ? (
                            <span className="ml-2 text-slate-200">{subdomains[0]}</span>
                        ) : (
                            <div className="mt-2 space-y-1">
                                {displayedSubdomains.map((subdomain, idx) => (
                                    <div key={idx} className="text-slate-200 pl-2">
                                        • {subdomain}
                                    </div>
                                ))}
                                {hasMoreSubdomains && !showAllSubdomains && (
                                    <button
                                        onClick={() => setShowAllSubdomains(true)}
                                        className="text-primary hover:text-blue-400 text-xs pl-2 mt-1"
                                    >
                                        + Show {subdomains.length - 5} more
                                    </button>
                                )}
                                {showAllSubdomains && hasMoreSubdomains && (
                                    <button
                                        onClick={() => setShowAllSubdomains(false)}
                                        className="text-primary hover:text-blue-400 text-xs pl-2 mt-1"
                                    >
                                        - Show less
                                    </button>
                                )}
                            </div>
                        )}
                    </div>
                    
                    {/* Provider */}
                    <div>
                        <span className="text-slate-500">Provider:</span>
                        <span className="ml-2 text-slate-200">{vulnerability.provider || remediation.provider}</span>
                    </div>
                    
                    {/* CNAME(s) */}
                    <div>
                        <span className="text-slate-500">Points to:</span>
                        {cnames.length === 1 ? (
                            <span className="ml-2 text-slate-200">{cnames[0]}</span>
                        ) : (
                            <div className="mt-1 text-slate-200 pl-2">
                                {cnames.map((cname, idx) => (
                                    <div key={idx}>• {cname}</div>
                                ))}
                            </div>
                        )}
                    </div>
                    
                    {isClaimable && (
                        <div className="col-span-full pt-2 border-t border-slate-700">
                            <span className={`${display.color} font-semibold`}>
                                ⚠️ {subdomains.length > 1 ? 'These resources can' : 'This resource can'} be claimed by an attacker!
                            </span>
                        </div>
                    )}
                </div>
            </div>

            {/* Remediation Steps */}
            {isExpanded && (
                <div className="border-t border-slate-700 pt-4 animate-in slide-in-from-top">
                    <h4 className="font-semibold mb-3 flex items-center gap-2">
                        <Wrench className="w-5 h-5 text-primary" />
                        How to Fix This Issue
                    </h4>
                    <div className="space-y-3">
                        {remediation.steps.map((step) => (
                            <div
                                key={step.step}
                                className={`flex gap-3 ${step.optional ? 'opacity-70' : ''}`}
                            >
                                <div className={`flex-shrink-0 w-8 h-8 rounded-full ${
                                    step.optional ? 'bg-slate-700' : 'bg-primary'
                                } flex items-center justify-center font-bold text-sm`}>
                                    {step.step}
                                </div>
                                <div className="flex-1">
                                    <h5 className="font-semibold mb-1">
                                        {step.action}
                                        {step.optional && <span className="text-slate-500 text-sm ml-2">(Optional)</span>}
                                    </h5>
                                    <p className="text-sm text-slate-400">{step.details}</p>
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {/* Collapsed CTA */}
            {!isExpanded && (
                <button
                    onClick={() => setIsExpanded(true)}
                    className="text-primary hover:text-blue-400 text-sm font-semibold transition-colors flex items-center gap-1"
                >
                    View Fix Instructions
                    <ChevronDown className="w-4 h-4" />
                </button>
            )}
        </div>
    );
};

export default RemediationCard;

