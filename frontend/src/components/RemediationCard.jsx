import React, { useState } from 'react';
import { AlertTriangle, CheckCircle, XCircle, ChevronDown, ChevronUp, Clock, Wrench } from 'lucide-react';

const RemediationCard = ({ vulnerability }) => {
    const [isExpanded, setIsExpanded] = useState(false);
    
    if (!vulnerability || !vulnerability.remediation) {
        return null;
    }

    const remediation = vulnerability.remediation;
    const isCritical = remediation.severity === 'CRITICAL';
    const isClaimable = vulnerability.claimable;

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
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    <div>
                        <span className="text-slate-500">Subdomain:</span>
                        <span className="ml-2 text-slate-200">{vulnerability.subdomain}</span>
                    </div>
                    <div>
                        <span className="text-slate-500">Provider:</span>
                        <span className="ml-2 text-slate-200">{vulnerability.provider}</span>
                    </div>
                    <div className="col-span-full">
                        <span className="text-slate-500">Points to:</span>
                        <span className="ml-2 text-slate-200">{vulnerability.cname}</span>
                    </div>
                    {isClaimable && (
                        <div className="col-span-full">
                            <span className={`${display.color} font-semibold`}>
                                ⚠️ This resource can be claimed by an attacker!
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

                    {/* Action Button */}
                    <div className="mt-4 pt-4 border-t border-slate-700">
                        <button className="btn-danger w-full md:w-auto">
                            Mark as Fixed
                        </button>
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

