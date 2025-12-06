import React from 'react';

const ScoreCard = ({ score }) => {
    const getColor = (score) => {
        if (score >= 90) return 'var(--color-success)';
        if (score >= 70) return 'var(--color-warning)';
        return 'var(--color-danger)';
    };

    return (
        <div className="card">
            <h2>Hygiene Score</h2>
            <div className="score-display" style={{ color: getColor(score) }}>
                {score}
            </div>
            <p style={{ color: 'var(--color-text-muted)' }}>
                {score >= 90 ? 'Excellent' : score >= 70 ? 'Needs Improvement' : 'Critical Issues Found'}
            </p>
        </div>
    );
};

export default ScoreCard;
