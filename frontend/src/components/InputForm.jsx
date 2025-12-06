import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Loader2 } from 'lucide-react';

const InputForm = () => {
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const [includeSubdomains, setIncludeSubdomains] = useState(false);
    const navigate = useNavigate();

    const handleSubmit = async (e) => {
        e.preventDefault();
        setLoading(true);

        try {
            const response = await fetch('http://localhost:8000/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    url,
                    include_subdomains: includeSubdomains 
                }),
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
            <form onSubmit={handleSubmit} className="space-y-4">
                <div className="flex flex-col md:flex-row gap-3">
                    <input
                        type="text"
                        placeholder="Enter domain (e.g., example.com)"
                        value={url}
                        onChange={(e) => setUrl(e.target.value)}
                        required
                        className="input-field flex-1"
                    />
                    <button 
                        type="submit" 
                        disabled={loading}
                        className="btn-primary flex items-center justify-center gap-2 whitespace-nowrap"
                    >
                        {loading ? (
                            <>
                                <Loader2 className="w-5 h-5 animate-spin" />
                                Starting Scan...
                            </>
                        ) : (
                            <>
                                <Search className="w-5 h-5" />
                                Scan Now
                            </>
                        )}
                    </button>
                </div>
                
                {/* Subdomain listing option */}
                <div className="flex items-center gap-2">
                    <input
                        type="checkbox"
                        id="includeSubdomains"
                        checked={includeSubdomains}
                        onChange={(e) => setIncludeSubdomains(e.target.checked)}
                        className="w-4 h-4 rounded border-slate-600 bg-dark-card text-primary focus:ring-primary focus:ring-offset-dark-bg cursor-pointer"
                    />
                    <label 
                        htmlFor="includeSubdomains" 
                        className="text-sm text-slate-300 cursor-pointer select-none"
                    >
                        Include full list of discovered subdomains in report
                    </label>
                </div>
                
                <p className="text-sm text-slate-400 text-left">
                    We'll analyze your domain for subdomain takeover vulnerabilities using our 3-stage verification pipeline.
                </p>
            </form>
        </div>
    );
};

export default InputForm;
