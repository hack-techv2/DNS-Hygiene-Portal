import React from 'react';
import { Link } from 'react-router-dom';
import { Shield, Search, AlertTriangle, History } from 'lucide-react';
import InputForm from '../components/InputForm';

const Home = () => {
    return (
        <div className="text-center space-y-12">
            {/* Navigation Link */}
            <div className="flex justify-end mb-4">
                <Link 
                    to="/history" 
                    className="inline-flex items-center gap-2 text-primary hover:text-blue-400 transition-colors"
                >
                    <History className="w-4 h-4" />
                    View Scan History
                </Link>
            </div>
            {/* Hero Section */}
            <div className="space-y-6">
                <div className="flex justify-center mb-6">
                    <Shield className="w-20 h-20 text-primary" />
                </div>
                <h1 className="text-5xl md:text-6xl font-extrabold">
                    DNS Hygiene Portal
                </h1>
                <p className="text-xl text-slate-300 max-w-2xl mx-auto">
                    Detect and prevent subdomain takeover attacks. Protect your domain from malicious actors claiming your abandoned subdomains.
                </p>
            </div>

            {/* Input Form */}
            <div className="max-w-2xl mx-auto">
                <InputForm />
            </div>

            {/* Features Grid */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-16 max-w-4xl mx-auto">
                <div className="card text-center hover:scale-105 transition-transform">
                    <Search className="w-12 h-12 text-primary mx-auto mb-4" />
                    <h3 className="font-bold mb-2">Discovery</h3>
                    <p className="text-sm text-slate-400">
                        Automated subdomain enumeration across your entire domain
                    </p>
                </div>
                <div className="card text-center hover:scale-105 transition-transform">
                    <AlertTriangle className="w-12 h-12 text-warning mx-auto mb-4" />
                    <h3 className="font-bold mb-2">Fingerprinting</h3>
                    <p className="text-sm text-slate-400">
                        Detect vulnerable CNAME records pointing to claimable services
                    </p>
                </div>
                <div className="card text-center hover:scale-105 transition-transform">
                    <Shield className="w-12 h-12 text-success mx-auto mb-4" />
                    <h3 className="font-bold mb-2">Verification</h3>
                    <p className="text-sm text-slate-400">
                        API-based confirmation eliminates false positives
                    </p>
                </div>
            </div>

            {/* Info Banner */}
            <div className="card bg-blue-500/10 border-blue-500/30 max-w-3xl mx-auto">
                <div className="flex items-start gap-4 text-left">
                    <Shield className="w-6 h-6 text-blue-400 flex-shrink-0 mt-1" />
                    <div>
                        <h4 className="font-semibold mb-2 text-blue-300">Public Good Initiative</h4>
                        <p className="text-sm text-slate-300">
                            This tool helps SMEs and organizations identify dangling DNS records that could be exploited 
                            for phishing, malware distribution, or reputation damage. Free to use, designed for safety.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Home;
