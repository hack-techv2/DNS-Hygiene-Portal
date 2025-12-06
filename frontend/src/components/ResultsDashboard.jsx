import React from 'react';

const ResultsDashboard = ({ data }) => {
    const details = data.details ? JSON.parse(data.details) : {};
    const records = details.records || {};
    const vulnerabilities = details.vulnerabilities || [];
    const subdomains = details.subdomains || [];

    return (
        <div className="details-grid">
            <div className="detail-item">
                <div className="detail-label">Vulnerabilities Found</div>
                {vulnerabilities.length > 0 ? (
                    <ul style={{ color: 'var(--color-danger)', textAlign: 'left' }}>
                        {vulnerabilities.map((v, i) => <li key={i}>{v}</li>)}
                    </ul>
                ) : (
                    <div style={{ color: 'var(--color-success)' }}>No obvious vulnerabilities detected.</div>
                )}
            </div>

            <div className="detail-item">
                <div className="detail-label">DNS Records Detected</div>
                <div className="detail-value">
                    {Object.keys(records).map(type => (
                        <div key={type} style={{ marginBottom: '0.5rem' }}>
                            <strong>{type}:</strong> {records[type].length} records
                        </div>
                    ))}
                </div>
            </div>

            <div className="detail-item">
                <div className="detail-label">Subdomains (Sample)</div>
                <div className="detail-value">
                    {subdomains.length > 0 ? (
                        <ul>
                            {subdomains.slice(0, 5).map(sub => <li key={sub}>{sub}</li>)}
                            {subdomains.length > 5 && <li>...and {subdomains.length - 5} more</li>}
                        </ul>
                    ) : "No subdomains found."}
                </div>
            </div>
        </div>
    );
};

export default ResultsDashboard;
