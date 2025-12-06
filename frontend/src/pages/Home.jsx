import React from 'react';
import InputForm from '../components/InputForm';

const Home = () => {
    return (
        <div>
            <div style={{ marginBottom: '4rem' }}>
                <h1>DNS Hygiene Portal</h1>
                <p style={{ fontSize: '1.2rem', color: 'var(--color-text-muted)', maxWidth: '600px', margin: '0 auto' }}>
                    Enhance your domain security by identifying vulnerable subdomains and misconfigured DNS records.
                </p>
            </div>
            <InputForm />
        </div>
    );
};

export default Home;
