import React from 'react';
import { Clock, AlertCircle, CheckCircle2, Search, Shield } from 'lucide-react';

const HistoryTimeline = ({ scanData }) => {
    // Generate timeline events based on scan progress
    const getTimelineEvents = () => {
        const events = [
            {
                id: 1,
                title: 'Scan Initiated',
                description: `Started DNS hygiene scan for ${scanData?.url}`,
                time: scanData?.created_at ? new Date(scanData.created_at).toLocaleString() : 'Just now',
                icon: <Search className="w-4 h-4" />,
                status: 'completed',
                color: 'blue'
            }
        ];

        if (scanData?.total_subdomains > 0) {
            events.push({
                id: 2,
                title: 'Subdomain Discovery',
                description: `Found ${scanData.total_subdomains} subdomain(s) to analyze`,
                time: 'Stage 1 completed',
                icon: <Search className="w-4 h-4" />,
                status: 'completed',
                color: 'blue'
            });
        }

        if (scanData?.status === 'completed' || scanData?.status === 'verification') {
            events.push({
                id: 3,
                title: 'Fingerprinting Complete',
                description: 'Checked all subdomains for takeover signatures',
                time: 'Stage 2 completed',
                icon: <Shield className="w-4 h-4" />,
                status: 'completed',
                color: 'blue'
            });
        }

        if (scanData?.status === 'completed') {
            const hasCritical = scanData?.critical_count > 0;
            events.push({
                id: 4,
                title: 'Verification Complete',
                description: hasCritical 
                    ? `Verified ${scanData.critical_count} critical vulnerabilities`
                    : 'No critical vulnerabilities found',
                time: 'Stage 3 completed',
                icon: hasCritical ? <AlertCircle className="w-4 h-4" /> : <CheckCircle2 className="w-4 h-4" />,
                status: 'completed',
                color: hasCritical ? 'red' : 'green'
            });
        }

        return events;
    };

    const events = getTimelineEvents();

    const getColorClasses = (color) => {
        const colors = {
            blue: {
                bg: 'bg-blue-500',
                border: 'border-blue-500',
                text: 'text-blue-400'
            },
            green: {
                bg: 'bg-success',
                border: 'border-success',
                text: 'text-success'
            },
            red: {
                bg: 'bg-danger',
                border: 'border-danger',
                text: 'text-danger'
            }
        };
        return colors[color] || colors.blue;
    };

    return (
        <div className="card">
            <div className="flex items-center gap-2 mb-6">
                <Clock className="w-5 h-5 text-primary" />
                <h3 className="text-xl font-bold">Scan Timeline</h3>
            </div>

            <div className="relative">
                {/* Vertical line */}
                <div className="absolute left-5 top-0 bottom-0 w-0.5 bg-slate-700"></div>

                {/* Events */}
                <div className="space-y-6">
                    {events.map((event, index) => {
                        const colors = getColorClasses(event.color);
                        const isLast = index === events.length - 1;
                        
                        return (
                            <div key={event.id} className="relative flex gap-4">
                                {/* Icon circle */}
                                <div className={`relative z-10 flex-shrink-0 w-10 h-10 rounded-full ${colors.bg} flex items-center justify-center text-white`}>
                                    {event.icon}
                                </div>

                                {/* Content */}
                                <div className={`flex-1 pb-6 ${isLast ? '' : 'border-b border-slate-700/50'}`}>
                                    <div className="flex items-start justify-between mb-1">
                                        <h4 className="font-semibold text-slate-200">{event.title}</h4>
                                        <span className="text-xs text-slate-500">{event.time}</span>
                                    </div>
                                    <p className="text-sm text-slate-400">{event.description}</p>
                                </div>
                            </div>
                        );
                    })}
                </div>
            </div>

            {/* Additional Info */}
            {scanData?.status === 'completed' && (
                <div className="mt-6 pt-6 border-t border-slate-700">
                    <div className="grid grid-cols-2 gap-4 text-center">
                        <div className="bg-dark-bg/40 rounded-lg p-3">
                            <div className="text-2xl font-bold text-success">{scanData.safe_count}</div>
                            <div className="text-sm text-slate-400">Safe Subdomains</div>
                        </div>
                        <div className="bg-dark-bg/40 rounded-lg p-3">
                            <div className="text-2xl font-bold text-danger">{scanData.critical_count}</div>
                            <div className="text-sm text-slate-400">Critical Issues</div>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default HistoryTimeline;

