import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, Loader2, Shield, AlertCircle } from 'lucide-react';

const InputForm = () => {
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const [includeSubdomains, setIncludeSubdomains] = useState(true);
    const [useSecurityTrails, setUseSecurityTrails] = useState(false);
    const [securityTrailsAvailable, setSecurityTrailsAvailable] = useState(false);
    const [configLoading, setConfigLoading] = useState(true);
    const navigate = useNavigate();

    // Check if SecurityTrails is configured on backend
    useEffect(() => {
        const checkSecurityTrails = async () => {
            try {
                const response = await fetch('/api/config/securitytrails');
                if (response.ok) {
                    const data = await response.json();
                    setSecurityTrailsAvailable(data.securitytrails?.configured || false);
                }
            } catch (error) {
                console.error('Failed to check SecurityTrails config:', error);
                setSecurityTrailsAvailable(false);
            } finally {
                setConfigLoading(false);
            }
        };
        checkSecurityTrails();
    }, []);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setLoading(true);

        try {
            const response = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    url,
                    include_subdomains: includeSubdomains,
                    use_securitytrails: useSecurityTrails && securityTrailsAvailable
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
                
                {/* Options container */}
                <div className="space-y-3">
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
                    
                    {/* SecurityTrails option */}
                    <div className="flex items-center gap-2">
                        <input
                            type="checkbox"
                            id="useSecurityTrails"
                            checked={useSecurityTrails}
                            onChange={(e) => setUseSecurityTrails(e.target.checked)}
                            disabled={!securityTrailsAvailable || configLoading}
                            className={`w-4 h-4 rounded border-slate-600 bg-dark-card focus:ring-primary focus:ring-offset-dark-bg ${
                                securityTrailsAvailable ? 'text-emerald-500 cursor-pointer' : 'text-slate-600 cursor-not-allowed opacity-50'
                            }`}
                        />
                        <label 
                            htmlFor="useSecurityTrails" 
                            className={`text-sm cursor-pointer select-none flex items-center gap-2 ${
                                securityTrailsAvailable ? 'text-slate-300' : 'text-slate-500'
                            }`}
                        >
                            <Shield className={`w-4 h-4 ${securityTrailsAvailable ? 'text-emerald-500' : 'text-slate-600'}`} />
                            Use SecurityTrails API for enhanced discovery
                            {configLoading && (
                                <Loader2 className="w-3 h-3 animate-spin text-slate-500" />
                            )}
                        </label>
                        {!configLoading && !securityTrailsAvailable && (
                            <span className="text-xs text-amber-500 flex items-center gap-1">
                                <AlertCircle className="w-3 h-3" />
                                API key not configured
                            </span>
                        )}
                    </div>
                </div>
                
                <p className="text-sm text-slate-400 text-left">
                    We'll analyze your domain for subdomain takeover vulnerabilities using our 3-stage verification pipeline.
                    {useSecurityTrails && securityTrailsAvailable && (
                        <span className="text-emerald-400 ml-1">
                            SecurityTrails will provide additional subdomain data.
                        </span>
                    )}
                </p>
            </form>
        </div>
    );
};

export default InputForm;
