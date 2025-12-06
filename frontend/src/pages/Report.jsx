import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import ScoreCard from '../components/ScoreCard';
import ResultsDashboard from '../components/ResultsDashboard';

const Report = () => {
    const [searchParams] = useSearchParams();
    const resultId = searchParams.get('resultId');
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);

    useEffect(() => {
        if (!resultId) return;

        const fetchData = async () => {
            try {
                const response = await fetch(`http://localhost:8000/report/${resultId}`);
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

    if (!resultId) return <div>No Result ID provided.</div>;
    if (error) return <div style={{ color: 'var(--color-danger)' }}>Error: {error}</div>;

    if (loading || (data && data.status === 'pending')) {
        return (
            <div style={{ marginTop: '20vh' }}>
                <div className="loading-spinner">⟳</div>
                <p>Scanning in progress...</p>
            </div>
        );
    }

    return (
        <div>
            <div style={{ marginBottom: '2rem', textAlign: 'left' }}>
                <a href="/" style={{ color: 'var(--color-primary)', textDecoration: 'none' }}>← Scan another URL</a>
            </div>

            <h1>Scan Report</h1>
            <p style={{ color: 'var(--color-text-muted)', marginBottom: '2rem' }}>Target: {data.url}</p>

            <ScoreCard score={data.score} />
            <ResultsDashboard data={data} />
        </div>
    );
};

export default Report;
