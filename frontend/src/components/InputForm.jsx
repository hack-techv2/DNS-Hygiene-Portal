import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';

const InputForm = () => {
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const navigate = useNavigate();

    const handleSubmit = async (e) => {
        e.preventDefault();
        setLoading(true);

        try {
            const response = await fetch('http://localhost:8000/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url }), // Send plain URL, backend handles parsing
            });

            if (!response.ok) throw new Error('Scan failed to start');

            const data = await response.json();
            navigate(`/report?resultId=${data.id}`);

        } catch (error) {
            console.error(error);
            alert('Failed to start scan: ' + error.message);
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="card">
            <form onSubmit={handleSubmit}>
                <div className="input-group">
                    <input
                        type="text"
                        placeholder="Enter domain (e.g., example.com)"
                        value={url}
                        onChange={(e) => setUrl(e.target.value)}
                        required
                    />
                    <button type="submit" disabled={loading}>
                        {loading ? 'Starting...' : 'Scan Now'}
                    </button>
                </div>
            </form>
        </div>
    );
};

export default InputForm;
